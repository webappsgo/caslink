package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

func TestAPIAdminSSLGetReturnsSettingsWithoutCredentials(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Mode = "production"
	cfg.Server.Domains = []string{"caslink.example.com"}
	cfg.Server.SSL.LetsEncrypt.Enabled = true
	cfg.Server.SSL.LetsEncrypt.Email = "admin@example.com"
	cfg.Server.SSL.LetsEncrypt.Challenge = "dns-01"
	cfg.Server.SSL.LetsEncrypt.DNS.Provider = "cloudflare"
	cfg.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	configDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(configDir, "ssl"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("ssl:\n  letsencrypt:\n    dns_credentials:\n      CF_DNS_API_TOKEN: super-secret-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h, _, _ := newAdminTestHandler(t)
	h.cfg, h.configDir = cfg, configDir
	w := httptest.NewRecorder()
	h.APIAdminSSL(w, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/ssl", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body = %s", w.Code, w.Body.String())
	}
	var envelope struct {
		Data adminSSLSettings `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Data.Enabled != "auto" || !envelope.Data.LetsEncrypt.Enabled || envelope.Data.LetsEncrypt.DNS.Provider != "cloudflare" || len(envelope.Data.Domains) != 1 || envelope.Data.Source != "none" {
		t.Fatalf("SSL settings = %+v", envelope.Data)
	}
	if strings.Contains(w.Body.String(), "super-secret-value") || strings.Contains(w.Body.String(), "dns_credentials") {
		t.Fatalf("GET leaked DNS credentials: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"last_attempt_at": null`) || !strings.Contains(w.Body.String(), `"last_error_code": null`) {
		t.Fatalf("GET omitted SSL status fields: %s", w.Body.String())
	}
}

func TestAPIAdminSSLUpdateValidatesAndAtomicallyPersists(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Mode = "production"
	cfg.Server.Domains = []string{"caslink.example.com"}
	configDir := t.TempDir()
	h := &AdminHandler{cfg: cfg, configDir: configDir}
	body := `{"enabled":"true","domains":["caslink.example.com","www.caslink.example.com"],"letsencrypt":{"enabled":true,"email":"admin@example.com","challenge":"dns-01","dns":{"provider":"cloudflare"}}}`
	w := httptest.NewRecorder()
	h.APIAdminSSL(w, httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/ssl", strings.NewReader(body)))
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), `"restart_required": true`) {
		t.Fatalf("PATCH status = %d, body = %s", w.Code, w.Body.String())
	}
	if !cfg.Server.SSL.Enabled || cfg.Server.SSL.EnabledMode != "true" || !cfg.Server.SSL.LetsEncrypt.Enabled || cfg.Server.SSL.LetsEncrypt.DNS.Provider != "cloudflare" || cfg.Server.SSL.LetsEncrypt.DNSProvider != "cloudflare" || len(cfg.Server.SSL.LetsEncrypt.Domains) != 2 {
		t.Fatalf("active SSL settings were not updated: %+v", cfg.Server.SSL)
	}
	stored, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stored), "provider: cloudflare") || strings.Contains(string(stored), "dns_provider:") {
		t.Fatalf("canonical SSL YAML was not persisted: %s", stored)
	}
	info, err := os.Stat(filepath.Join(configDir, "server.yml"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("server.yml permissions = %v, err=%v; want 0600", info, err)
	}

	badRequest := httptest.NewRecorder()
	h.APIAdminSSL(badRequest, httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/ssl", strings.NewReader(`{"letsencrypt":{"dns_credentials":{"CF_DNS_API_TOKEN":"secret"}}}`)))
	if badRequest.Code != http.StatusBadRequest || strings.Contains(badRequest.Body.String(), "CF_DNS_API_TOKEN") || strings.Contains(badRequest.Body.String(), "super-secret-value") {
		t.Fatalf("secret-field PATCH status/body = %d/%s", badRequest.Code, badRequest.Body.String())
	}
	legacyProvider := httptest.NewRecorder()
	h.APIAdminSSL(legacyProvider, httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/ssl", strings.NewReader(`{"letsencrypt":{"dns_provider":"cloudflare"}}`)))
	if legacyProvider.Code != http.StatusBadRequest {
		t.Fatalf("legacy DNS provider field status/body = %d/%s", legacyProvider.Code, legacyProvider.Body.String())
	}
}

func TestAPIAdminSSLUpdatePersistsAutomaticListenerMode(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.SSL.EnabledMode = "false"
	h := &AdminHandler{cfg: cfg, configDir: t.TempDir()}
	w := httptest.NewRecorder()
	h.APIAdminSSL(w, httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/ssl", strings.NewReader(`{"enabled":"auto"}`)))
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), `"restart_required": true`) {
		t.Fatalf("PATCH status/body = %d/%s", w.Code, w.Body.String())
	}
	if cfg.Server.SSL.EnabledMode != "auto" {
		t.Fatalf("active SSL mode = %q, want auto", cfg.Server.SSL.EnabledMode)
	}
	stored, err := os.ReadFile(filepath.Join(h.configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stored), "enabled: auto") {
		t.Fatalf("automatic TLS listener mode was not persisted: %s", stored)
	}
}

func TestAPIAdminSSLUpdateRejectsInvalidMergedSettingsWithoutMutation(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Mode = "production"
	cfg.Server.SSL.LetsEncrypt.Challenge = "http-01"
	cfg.Server.SSL.LetsEncrypt.Email = "valid@example.com"
	h := &AdminHandler{cfg: cfg, configDir: t.TempDir()}
	for _, body := range []string{
		`{"letsencrypt":{"challenge":"unsupported"}}`,
		`{"domains":["invalid_domain"]}`,
		`{"enabled":"automatic"}`,
		`{"certificate_source":"app"}`,
	} {
		w := httptest.NewRecorder()
		h.APIAdminSSL(w, httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/ssl", strings.NewReader(body)))
		want := http.StatusUnprocessableEntity
		if strings.Contains(body, "certificate_source") {
			want = http.StatusBadRequest
		}
		if w.Code != want {
			t.Errorf("PATCH %s status = %d, want %d: %s", body, w.Code, want, w.Body.String())
		}
		if cfg.Server.SSL.Enabled || cfg.Server.SSL.LetsEncrypt.Challenge != "http-01" || len(cfg.Server.SSL.LetsEncrypt.Domains) != 0 {
			t.Fatalf("invalid PATCH mutated active SSL settings: %+v", cfg.Server.SSL)
		}
	}
}

func TestAPIAdminSSLRenewChecksOwnershipAndUsesBoundedCallback(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Mode = "production"
	cfg.Server.Domains = []string{"caslink.example.com"}
	configDir := t.TempDir()
	h, _, _ := newAdminTestHandler(t)
	h.cfg, h.configDir = cfg, configDir
	request := httptest.NewRequest(http.MethodPost, "https://caslink.example.com/api/v1/server/admin/ssl/renew", nil)
	request.Host = "caslink.example.com"
	conflict := httptest.NewRecorder()
	h.APIAdminSSLRenew(conflict, request)
	if conflict.Code != http.StatusConflict || !strings.Contains(conflict.Body.String(), "none") {
		t.Fatalf("missing certificate renew status/body = %d/%s", conflict.Code, conflict.Body.String())
	}

	if err := writeTestServerCertificate(configDir, "caslink.example.com"); err != nil {
		t.Fatal(err)
	}
	called := false
	h.SetServerSSLRenewer(func(ctx context.Context, fqdn string) (time.Time, error) {
		called = true
		if fqdn != "caslink.example.com" {
			t.Fatalf("renewal FQDN = %q", fqdn)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("renewal callback had no deadline")
		}
		return time.Now().UTC().Add(90 * 24 * time.Hour), nil
	})
	renewed := httptest.NewRecorder()
	h.APIAdminSSLRenew(renewed, request)
	if renewed.Code != http.StatusOK || !called || !strings.Contains(renewed.Body.String(), `"renewed": true`) {
		t.Fatalf("renew status/body/called = %d/%s/%v", renewed.Code, renewed.Body.String(), called)
	}

	h.SetServerSSLRenewer(func(context.Context, string) (time.Time, error) {
		return time.Time{}, errors.New("credential=must-not-leak")
	})
	failed := httptest.NewRecorder()
	h.APIAdminSSLRenew(failed, request)
	if failed.Code != http.StatusBadGateway || strings.Contains(failed.Body.String(), "must-not-leak") {
		t.Fatalf("failed renewal status/body = %d/%s", failed.Code, failed.Body.String())
	}
	restartedHandler := &AdminHandler{cfg: cfg, configDir: configDir, store: h.store}
	status := httptest.NewRecorder()
	restartedHandler.APIAdminSSL(status, httptest.NewRequest(http.MethodGet, "https://caslink.example.com/api/v1/server/admin/ssl", nil))
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"last_error_code": "ACME_ERROR"`) || !strings.Contains(status.Body.String(), `"last_attempt_at": "`) {
		t.Fatalf("persisted renewal status after handler recreation = %d/%s", status.Code, status.Body.String())
	}
}

func writeTestServerCertificate(configDir, fqdn string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: fqdn},
		DNSNames:     []string{fqdn},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	certificateDir := filepath.Join(configDir, "ssl", "letsencrypt", fqdn)
	if err := os.MkdirAll(certificateDir, 0700); err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey})
	if err := os.WriteFile(filepath.Join(certificateDir, "fullchain.pem"), certPEM, 0600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(certificateDir, "privkey.pem"), keyPEM, 0600)
}
