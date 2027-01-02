package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/redis/go-redis/v9"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	"github.com/webappsgo/caslink/src/mode"
	"github.com/webappsgo/caslink/src/server/handler"
	"github.com/webappsgo/caslink/src/server/model"
	"github.com/webappsgo/caslink/src/server/routecontract"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/securitykey"
	"github.com/webappsgo/caslink/src/server/store"
	appssl "github.com/webappsgo/caslink/src/ssl"
	appswagger "github.com/webappsgo/caslink/src/swagger"
	xhtml "golang.org/x/net/html"
)

func TestOptionalOIDCInitializationFailureDoesNotBlockServer(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Auth.OIDC.Enabled = true
	if got := initializeOptionalOIDCHandler(nil, cfg, nil); got != nil {
		t.Fatalf("OIDC handler = %v, want disabled optional feature", got)
	}
	if cfg.Server.Auth.OIDC.Enabled {
		t.Fatal("OIDC configuration remained enabled after its handler could not initialize")
	}
}

func TestClusterRemovalGateClearsCachedSharedSecrets(t *testing.T) {
	cfg := config.DefaultConfig()
	srv := &Server{config: cfg}
	srv.setInstallationSecrets([]byte("current"), []byte("previous"), time.Now().Add(time.Hour))
	srv.setOperatorHash([]byte("operator-hash"))
	cfg.Server.Security.SetRuntimeEncryptionKey("cluster-key", 4)

	srv.gateClusterRemoval()

	current, previous, previousUntil := srv.installationSecretsSnapshot()
	if len(current) != 0 || len(previous) != 0 || !previousUntil.IsZero() {
		t.Fatalf("cached installation secrets remain: current=%t previous=%t previousUntil=%v", len(current) != 0, len(previous) != 0, previousUntil)
	}
	if got := srv.operatorHashSnapshot(); len(got) != 0 {
		t.Fatalf("cached operator hash remains: %x", got)
	}
	if got := cfg.Server.Security.RuntimeEncryptionKey(); got != "" {
		t.Fatalf("runtime cluster encryption key = %q, want empty", got)
	}
	if got := cfg.Server.Security.RuntimeEncryptionKeyVersion(); got != 0 {
		t.Fatalf("runtime cluster encryption key version = %d, want 0", got)
	}
	if !srv.clusterRemoved.Load() {
		t.Fatal("cluster removal gate was not activated")
	}
}

func TestClusterHeartbeatLoopUpdatesServedHealthSnapshot(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"config", "data", "logs", "backups"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatalf("create %s directory: %v", name, err)
		}
	}
	configDir := filepath.Join(root, "config")
	cfg := config.DefaultConfig()
	cfg.Server.Address = "127.0.0.1"
	cfg.Server.FQDN = "health-test.example"
	cfg.Server.Mode = "development"
	cfg.Server.Cluster.NodeID = "health-local"
	cfg.Server.Cluster.DisplayName = "Health test node"
	writeTestEncryptionKey(t, configDir, cfg)
	srv, err := New(cfg, mode.Development, filepath.Join(root, "data"), filepath.Join(root, "logs"), "", (*logger.Logger)(nil), "test", "test-commit", "test-date", "", configDir, filepath.Join(root, "backups"))
	if err != nil {
		t.Fatalf("construct server: %v", err)
	}

	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	t.Cleanup(func() { _ = cache.Close() })
	clusterStore := store.NewTestClusterStoreFromStore(srv.store, "postgres", "redis", cache)
	if _, err := clusterStore.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_nodes (
		id TEXT PRIMARY KEY, hostname TEXT NOT NULL, ip_address TEXT NOT NULL DEFAULT '',
		public_url TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '', commit_hash TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'healthy', joined_at DATETIME NOT NULL, display_name TEXT NOT NULL DEFAULT '',
		uptime_seconds BIGINT NOT NULL DEFAULT 0, last_heartbeat DATETIME NOT NULL,
		system_info TEXT NOT NULL DEFAULT '{}', installation_secret_version INTEGER NOT NULL DEFAULT 0,
		server_security_encryption_key_version INTEGER NOT NULL DEFAULT 0,
		cookie_signing_key_version INTEGER NOT NULL DEFAULT 0,
		csrf_token_secret_version INTEGER NOT NULL DEFAULT 0, learned_origins_version TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		t.Fatalf("create shared node registry: %v", err)
	}
	if _, err := clusterStore.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_cluster_state (
		key TEXT NOT NULL, node_id TEXT NOT NULL DEFAULT '', value TEXT NOT NULL,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (key, node_id)
	)`); err != nil {
		t.Fatalf("create shared cluster state: %v", err)
	}
	srv.store = clusterStore
	srv.clusterService = service.NewClusterService(clusterStore)
	srv.clusterService.SetConfigDir(configDir)
	srv.clusterService.SetDataDir(filepath.Join(root, "data"))

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for health endpoint: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	startResult := make(chan error, 1)
	go func() {
		startResult <- srv.StartWithListeners(ctx, "127.0.0.1", listener.Addr().(*net.TCPAddr).Port, ServerListeners{HTTP: listener}, nil, nil)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-startResult:
			if err != nil {
				t.Errorf("server shutdown: %v", err)
			}
		case <-time.After(35 * time.Second):
			t.Error("server did not stop during cleanup")
		}
		_ = srv.Stop()
	})

	client := &http.Client{Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	endpoint := "http://" + listener.Addr().String() + cfg.Server.APIBasePath() + "/server/healthz"
	readClusterStatus := func() (result handler.HealthResponse, status int, err error) {
		request, err := http.NewRequest(http.MethodGet, endpoint, nil)
		if err != nil {
			return handler.HealthResponse{}, 0, err
		}
		request.Header.Set("Accept", "application/json")
		response, err := client.Do(request)
		if err != nil {
			return handler.HealthResponse{}, 0, err
		}
		defer func() {
			if closeErr := response.Body.Close(); closeErr != nil && err == nil {
				err = fmt.Errorf("close cluster health response: %w", closeErr)
			}
		}()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			return handler.HealthResponse{}, response.StatusCode, err
		}
		var health handler.HealthResponse
		if err := json.Unmarshal(body, &health); err != nil {
			return handler.HealthResponse{}, response.StatusCode, fmt.Errorf("decode response body %q: %w", body, err)
		}
		return health, response.StatusCode, nil
	}
	waitForStatus := func(want string, timeout time.Duration) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			health, code, err := readClusterStatus()
			if err == nil && code == http.StatusOK && health.Cluster.Enabled && health.Cluster.Status == want {
				return
			}
			time.Sleep(time.Second)
		}
		health, code, err := readClusterStatus()
		if err != nil {
			t.Fatalf("read final %q cluster health: %v", want, err)
		}
		t.Fatalf("served cluster health = enabled %t, status %q, HTTP %d; want enabled and %q", health.Cluster.Enabled, health.Cluster.Status, code, want)
	}

	waitForStatus("connected", 35*time.Second)
	if _, err := clusterStore.ServerDB.Exec(`CREATE TRIGGER fail_health_local_heartbeat BEFORE UPDATE ON srv_nodes
		WHEN OLD.id='health-local' AND NEW.last_heartbeat <> OLD.last_heartbeat
		BEGIN SELECT RAISE(FAIL, 'forced heartbeat write failure'); END`); err != nil {
		t.Fatalf("install heartbeat failure trigger: %v", err)
	}
	waitForStatus("disconnected", 65*time.Second)
}

func TestServerCertificateRenewalsAreSerialized(t *testing.T) {
	srv := &Server{}
	var stateMu sync.Mutex
	active, maximum := 0, 0
	var workers sync.WaitGroup
	for i := 0; i < 8; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			_, err := srv.withServerSSLCertLock(func() (*tls.Certificate, error) {
				stateMu.Lock()
				active++
				if active > maximum {
					maximum = active
				}
				stateMu.Unlock()
				time.Sleep(time.Millisecond)
				stateMu.Lock()
				active--
				stateMu.Unlock()
				return &tls.Certificate{}, nil
			})
			if err != nil {
				t.Errorf("serialized certificate renewal: %v", err)
			}
		}()
	}
	workers.Wait()
	if maximum != 1 {
		t.Fatalf("maximum concurrent certificate renewals = %d, want 1", maximum)
	}
}

func TestNotifyUpdateRollbackRecordsVersionedAuditEvents(t *testing.T) {
	st := newSchemaTestStore(t)
	srv := &Server{store: st, notificationService: service.NewNotificationService(st)}
	if err := srv.NotifyUpdateRollback(context.Background(), "1.2.2", "1.2.3", "readiness", "candidate did not become ready"); err != nil {
		t.Fatal(err)
	}
	events, _, err := service.NewAuditService(st).ListEvents(context.Background(), 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, event := range events {
		seen[event.Action] = true
		if event.Action == "update.rolled_back" && (!strings.Contains(event.Details, `"previous_version":"1.2.2"`) || strings.Contains(event.Details, "InstallPath")) {
			t.Errorf("rollback audit details are incomplete or expose a path: %s", event.Details)
		}
	}
	if !seen["update.rollback_started"] || !seen["update.rolled_back"] {
		t.Fatalf("rollback audit actions = %v", seen)
	}
}

func TestStartWithListenerValidatesLifecycleInputs(t *testing.T) {
	var server Server
	if err := server.StartWithListener(context.Background(), nil, nil, nil); err == nil {
		t.Fatal("nil listener was accepted")
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := server.StartWithListener(ctx, listener, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context error = %v, want context.Canceled", err)
	}
	if _, err := listener.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("listener after canceled startup = %v, want net.ErrClosed", err)
	}
}

func TestStartWithListenersClosesPreboundSocketsOnCanceledStartup(t *testing.T) {
	openListener := func() net.Listener {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return listener
	}
	listeners := ServerListeners{HTTP: openListener(), HTTPS: openListener()}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var server Server
	if err := server.StartWithListeners(ctx, "127.0.0.1", 0, listeners, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context error = %v, want context.Canceled", err)
	}
	for _, listener := range []net.Listener{listeners.HTTP, listeners.HTTPS} {
		if _, err := listener.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Errorf("listener %s after canceled startup = %v, want net.ErrClosed", listener.Addr(), err)
		}
	}
}

func TestDualPortListenersServeHTTPAndHTTPSAndShutdown(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"config", "data", "logs", "backups"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatalf("create %s directory: %v", name, err)
		}
	}
	listen := func() net.Listener {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return listener
	}
	httpListener, httpsListener := listen(), listen()
	t.Cleanup(func() {
		_ = httpListener.Close()
		_ = httpsListener.Close()
	})
	httpPort := httpListener.Addr().(*net.TCPAddr).Port
	httpsPort := httpsListener.Addr().(*net.TCPAddr).Port
	if httpPort == httpsPort {
		t.Fatal("ephemeral HTTP and HTTPS listeners unexpectedly share a port")
	}

	cfg := config.DefaultConfig()
	writeTestEncryptionKey(t, filepath.Join(root, "config"), cfg)
	cfg.Server.Address = "127.0.0.1"
	cfg.Server.Port = httpPort
	cfg.Server.HTTPSPort = httpsPort
	cfg.Server.FQDN = "localhost"
	cfg.Server.Domains = []string{"example.com"}
	cfg.Server.Mode = "development"
	cfg.Server.SSL.Enabled = true
	srv, err := New(cfg, mode.Development, filepath.Join(root, "data"), filepath.Join(root, "logs"), "", (*logger.Logger)(nil), "test", "test-commit", "test-date", "", filepath.Join(root, "config"), filepath.Join(root, "backups"))
	if err != nil {
		t.Fatalf("construct server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{}, 1)
	startResult := make(chan error, 1)
	startStarted, startFinished := false, false
	t.Cleanup(func() {
		cancel()
		if !startStarted {
			_ = srv.Stop()
			return
		}
		if !startFinished {
			select {
			case err := <-startResult:
				if err != nil {
					t.Errorf("server shutdown during test cleanup: %v", err)
				}
			case <-time.After(35 * time.Second):
				t.Error("server did not stop during test cleanup")
			}
		}
	})
	waitForStart := func() error {
		err := <-startResult
		startFinished = true
		return err
	}

	certificateServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer certificateServer.Close()
	certificate := certificateServer.TLS.Certificates[0]
	certificateDirectory := filepath.Join(root, "config", "ssl", "local", "example.com")
	if err := os.MkdirAll(certificateDirectory, 0700); err != nil {
		t.Fatalf("create local certificate directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(certificateDirectory, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}), 0600); err != nil {
		t.Fatalf("write local certificate: %v", err)
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatalf("marshal test TLS private key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(certificateDirectory, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey}), 0600); err != nil {
		t.Fatalf("write local private key: %v", err)
	}
	leaf := certificate.Leaf
	if leaf == nil {
		leaf, err = x509.ParseCertificate(certificate.Certificate[0])
		if err != nil {
			t.Fatalf("parse test TLS certificate: %v", err)
		}
	}
	srv.diskCerts.Store("example.com", diskCertEntry{cert: &certificate, loadedAt: time.Now()})
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
		},
	}}
	defer client.CloseIdleConnections()

	startStarted = true
	go func() {
		startResult <- srv.StartWithListeners(ctx, "127.0.0.1", httpPort, ServerListeners{HTTP: httpListener, HTTPS: httpsListener}, nil, ready)
	}()
	select {
	case <-ready:
	case err := <-startResult:
		startFinished = true
		cancel()
		t.Fatalf("server stopped before listeners became ready: %v", err)
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("HTTP listener did not become ready")
	}

	for _, endpoint := range []string{
		"http://localhost:" + strconv.Itoa(httpPort) + "/server/healthz",
		"https://example.com:" + strconv.Itoa(httpsPort) + "/server/healthz",
	} {
		var response *http.Response
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			response, err = client.Get(endpoint)
			if err == nil {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if err != nil {
			cancel()
			_ = waitForStart()
			t.Fatalf("request to %s: %v", endpoint, err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			cancel()
			_ = waitForStart()
			t.Fatalf("request to %s status = %d, want 200", endpoint, response.StatusCode)
		}
	}
	if cfg.Server.ListenPort != httpPort || cfg.Server.TLSListenPort != httpsPort {
		cancel()
		_ = waitForStart()
		t.Fatalf("runtime listener ports = %d,%d, want %d,%d", cfg.Server.ListenPort, cfg.Server.TLSListenPort, httpPort, httpsPort)
	}
	cancel()
	select {
	case err := <-startResult:
		startFinished = true
		if err != nil {
			t.Fatalf("server shutdown: %v", err)
		}
	case <-time.After(35 * time.Second):
		t.Fatal("server did not stop after context cancellation")
	}
}

func writeTestEncryptionKey(t *testing.T, configDir string, cfg *config.ServerConfig) {
	t.Helper()
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x4a}, 32))
	cfg.Server.Security.EncryptionKeyVersion = 1
	if err := config.Save(configDir, cfg); err != nil {
		t.Fatalf("save test encryption key: %v", err)
	}
}

func TestStartWithListenersRequiresCertificateWhenHTTPSIsActive(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Server.SSL.Enabled = true
	cfg.Server.Domains = []string{"missing.example.test"}
	srv := &Server{config: cfg, configDir: configDir}
	ready := make(chan struct{}, 1)
	err = srv.StartWithListeners(context.Background(), "127.0.0.1", 0, ServerListeners{HTTP: listener}, nil, ready)
	if err == nil {
		t.Fatal("HTTPS startup succeeded without a certificate")
	}
	if !strings.Contains(err.Error(), "missing.example.test") {
		t.Errorf("startup error does not name configured host: %v", err)
	}
	for _, path := range appssl.CertificateLookupPaths("missing.example.test", configDir) {
		if !strings.Contains(err.Error(), path) {
			t.Errorf("startup error does not name checked path %q: %v", path, err)
		}
	}
	if _, err := listener.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("listener after rejected startup = %v, want net.ErrClosed", err)
	}
	select {
	case <-ready:
		t.Fatal("startup signaled readiness without a certificate")
	default:
	}
}

func TestServeOnListenerSignalsReadyAndServesRequests(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})}
	ready := make(chan struct{}, 1)
	serveErrors := serveOnListener(server, listener, ready)
	select {
	case <-ready:
	case <-time.After(time.Second):
		t.Fatal("HTTP accept loop did not signal readiness")
	}

	response, err := http.Get("http://" + listener.Addr().String())
	if err != nil {
		t.Fatalf("request after readiness: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("response status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}

	shutdownContext, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownContext); err != nil {
		t.Fatalf("graceful HTTP shutdown: %v", err)
	}
	select {
	case err := <-serveErrors:
		if err != nil {
			t.Fatalf("HTTP serve error after shutdown: %v", err)
		}
	default:
	}
}

// newTestServer builds a *Server with just enough state populated to
// exercise the pure/near-pure handler methods below, without going through
// New() (which requires a full runtime: DB, scheduler, Tor, etc. — out of
// scope for unit tests per AI.md PART 29).
func newTestServer(t *testing.T, cfg *config.ServerConfig) *Server {
	t.Helper()
	if cfg == nil {
		cfg = &config.ServerConfig{}
	}
	return &Server{
		config: cfg,
		store:  newSchemaTestStore(t),
	}
}

func TestRegisterDevelopmentErrorRoute(t *testing.T) {
	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Test-Middleware", "registered")
			next.ServeHTTP(w, r)
		})
	})
	registerDevelopmentErrorRoute(router, true, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/debug/error500", nil))
	if response.Code != http.StatusInternalServerError || response.Header().Get("X-Test-Middleware") != "registered" {
		t.Fatalf("development route response = status %d, middleware %q", response.Code, response.Header().Get("X-Test-Middleware"))
	}

	productionRouter := chi.NewRouter()
	registerDevelopmentErrorRoute(productionRouter, false, func(http.ResponseWriter, *http.Request) {})
	response = httptest.NewRecorder()
	productionRouter.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/debug/error500", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("production debug route status = %d, want 404", response.Code)
	}
}

func TestConfiguredAccountAndAuthRoutesRemainRegistered(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"config", "data", "logs", "backups"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatalf("create %s directory: %v", name, err)
		}
	}
	cfg := config.DefaultConfig()
	cfg.Server.FQDN = "caslink.test"
	cfg.Server.Domains = []string{"caslink.test"}
	cfg.Server.Mode = "development"
	cfg.Server.Orgs.Enabled = true
	cfg.Server.Orgs.Creation.Mode = "invite"
	cfg.Server.Features.Billing.Enabled = true
	cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	srv, err := New(cfg, mode.Development, filepath.Join(root, "data"), filepath.Join(root, "logs"), "", (*logger.Logger)(nil), "test", "test-commit", "test-date", "", filepath.Join(root, "config"), filepath.Join(root, "backups"))
	if err != nil {
		t.Fatalf("construct server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Stop() })
	apiBase := strings.TrimRight(cfg.Server.APIBasePath(), "/")
	adminAPIBase := apiBase + "/server/" + cfg.Server.AdminPath
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/server/auth/register"},
		{http.MethodPost, "/server/auth/register"},
		{http.MethodGet, "/server/auth/verify/test-token"},
		{http.MethodPost, "/server/auth/verify/test-token"},
		{http.MethodGet, "/server/auth/invite/user/test-token"},
		{http.MethodPost, "/server/auth/invite/user/test-token"},
		{http.MethodGet, "/server/auth/activate/test-token"},
		{http.MethodPost, "/server/auth/activate/test-token"},
		{http.MethodPost, apiBase + "/server/auth/register"},
		{http.MethodPost, apiBase + "/server/auth/verify"},
		{http.MethodGet, apiBase + "/server/auth/invite/user/test-token"},
		{http.MethodPost, apiBase + "/server/auth/invite/user/test-token"},
		{http.MethodGet, apiBase + "/server/auth/activate/test-token"},
		{http.MethodPost, apiBase + "/server/auth/activate/test-token"},
		{http.MethodGet, "/server/" + cfg.Server.AdminPath + "/billing"},
		{http.MethodGet, "/server/" + cfg.Server.AdminPath + "/moderation/orgs"},
		{http.MethodGet, "/server/" + cfg.Server.AdminPath + "/moderation/orgs/new"},
		{http.MethodGet, "/server/" + cfg.Server.AdminPath + "/moderation/orgs/invites"},
		{http.MethodGet, "/server/" + cfg.Server.AdminPath + "/users"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/users"},
		{http.MethodGet, "/server/" + cfg.Server.AdminPath + "/users/invites"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/users/invites/1/revoke"},
		{http.MethodGet, "/server/" + cfg.Server.AdminPath + "/users/roles"},
		{http.MethodGet, "/server/" + cfg.Server.AdminPath + "/moderation/users"},
		{http.MethodGet, "/server/" + cfg.Server.AdminPath + "/moderation/users/1"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/users/invites"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/users/roles"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/users/roles/1"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/users/roles/1/delete"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/moderation/users/1/disable"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/moderation/users/1/enable"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/moderation/users/1/delete"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/moderation/users/1/sessions/revoke"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/moderation/users/1/role"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/moderation/users/1/password-reset"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/moderation/users/1/2fa/disable"},
		{http.MethodGet, adminAPIBase + "/users"},
		{http.MethodPost, adminAPIBase + "/users"},
		{http.MethodGet, adminAPIBase + "/roles"},
		{http.MethodPost, adminAPIBase + "/roles"},
		{http.MethodGet, adminAPIBase + "/roles/1"},
		{http.MethodPatch, adminAPIBase + "/roles/1"},
		{http.MethodDelete, adminAPIBase + "/roles/1"},
		{http.MethodGet, adminAPIBase + "/moderation/users"},
		{http.MethodGet, adminAPIBase + "/moderation/users/1"},
		{http.MethodGet, adminAPIBase + "/users/invites"},
		{http.MethodPost, adminAPIBase + "/users/invites"},
		{http.MethodGet, adminAPIBase + "/users/invites/1"},
		{http.MethodDelete, adminAPIBase + "/users/invites/1"},
		{http.MethodPost, adminAPIBase + "/moderation/users/1/disable"},
		{http.MethodPost, adminAPIBase + "/moderation/users/1/enable"},
		{http.MethodDelete, adminAPIBase + "/moderation/users/1"},
		{http.MethodPost, adminAPIBase + "/moderation/users/1/sessions/revoke"},
		{http.MethodPut, adminAPIBase + "/moderation/users/1/role"},
		{http.MethodPost, adminAPIBase + "/moderation/users/1/password-reset"},
		{http.MethodPost, adminAPIBase + "/moderation/users/1/2fa/disable"},
	} {
		routeContext := chi.NewRouteContext()
		if !srv.router.Match(routeContext, route.method, route.path) {
			t.Errorf("configured account route is not registered: %s %s", route.method, route.path)
		}
	}
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/server/" + cfg.Server.AdminPath + "/domains"},
		{http.MethodGet, "/server/" + cfg.Server.AdminPath + "/domains/example.test"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/domains/example.test/suspend"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/domains/example.test/unsuspend"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/domains/example.test/delete"},
		{http.MethodGet, adminAPIBase + "/domains"},
		{http.MethodGet, adminAPIBase + "/domains/example.test"},
		{http.MethodDelete, adminAPIBase + "/domains/example.test"},
		{http.MethodPost, adminAPIBase + "/domains/example.test/suspend"},
		{http.MethodPost, adminAPIBase + "/domains/example.test/unsuspend"},
		{http.MethodPost, adminAPIBase + "/domains/example.test/ssl/renew"},
	} {
		routeContext := chi.NewRouteContext()
		if !srv.router.Match(routeContext, route.method, route.path) {
			t.Errorf("required account or custom-domain route was not registered: %s %s", route.method, route.path)
		}
	}
}

func TestNewServerRegistersAndServesPublicRoutes(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"config", "data", "logs", "backups"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatalf("create %s directory: %v", name, err)
		}
	}

	cfg := config.DefaultConfig()
	cfg.Server.FQDN = "caslink.test"
	cfg.Server.Domains = []string{"caslink.test"}
	cfg.Server.Mode = "development"
	cfg.Healthz.RootAlias = true
	cfg.Server.Orgs.Creation.Mode = "invite"
	cfg.Server.Features.Billing.Enabled = true
	cfg.Server.Features.Federation.Enabled = true
	cfg.Server.Security.Allowlist = []config.AllowlistConfigEntry{
		{CIDR: "192.0.2.0/24"},
		{CIDR: "198.51.100.0/24"},
	}
	cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	configDir := filepath.Join(root, "config")
	if err := config.SetSecretConfigValues(configDir, map[string]any{
		"security.encryption_key":         cfg.Server.Security.EncryptionKey,
		"security.encryption_key_version": 1,
	}); err != nil {
		t.Fatalf("write server secrets: %v", err)
	}
	if savedKey, found, err := config.GetSecretValue(configDir, "security.encryption_key"); err != nil || !found || savedKey != cfg.Server.Security.EncryptionKey {
		t.Fatalf("persist encryption key fixture: found=%t err=%v", found, err)
	}
	cfg.CLI.Debug = true
	srv, err := New(cfg, mode.Development, filepath.Join(root, "data"), filepath.Join(root, "logs"), "", (*logger.Logger)(nil), "test", "test-commit", "test-date", "", configDir, filepath.Join(root, "backups"))
	if err != nil {
		_, keyRemains, secretErr := config.GetSecretValue(configDir, "security.encryption_key")
		entries, _ := os.ReadDir(configDir)
		entryNames := make([]string, 0, len(entries))
		for _, entry := range entries {
			entryNames = append(entryNames, entry.Name())
		}
		t.Fatalf("construct server: %v (key remains=%t, secrets read error=%v, config entries=%v)", err, keyRemains, secretErr, entryNames)
	}
	t.Cleanup(func() { _ = srv.Stop() })
	localeResponse := httptest.NewRecorder()
	srv.router.ServeHTTP(localeResponse, httptest.NewRequest(http.MethodGet, "/locales/en.json", nil))
	if localeResponse.Code != http.StatusNotFound {
		t.Fatalf("locale JSON route status = %d, want %d", localeResponse.Code, http.StatusNotFound)
	}
	publicRequest := func(method, target string) *http.Request {
		request := httptest.NewRequest(method, target, nil)
		request.Host = "caslink.test"
		return request
	}
	hasOIDCOperation := func(body []byte) bool {
		var spec struct {
			Paths map[string]json.RawMessage `json:"paths"`
		}
		if err := json.Unmarshal(body, &spec); err != nil {
			t.Fatalf("decode OpenAPI response: %v", err)
		}
		_, exists := spec.Paths["/server/auth/oidc/{provider}"]
		return exists
	}
	providerPath := "/server/auth/oidc/work"
	if !srv.router.Match(chi.NewRouteContext(), http.MethodGet, providerPath) {
		t.Fatal("disabled OIDC route is missing from the route superset")
	}
	providerResponse := httptest.NewRecorder()
	srv.router.ServeHTTP(providerResponse, publicRequest(http.MethodGet, providerPath))
	if providerResponse.Code != http.StatusNotFound {
		t.Fatalf("disabled OIDC provider route status = %d, want 404", providerResponse.Code)
	}
	openAPIResponse := httptest.NewRecorder()
	srv.router.ServeHTTP(openAPIResponse, publicRequest(http.MethodGet, "/api/swagger"))
	if hasOIDCOperation(openAPIResponse.Body.Bytes()) {
		var mounted []string
		for _, route := range srv.routeRegistry.MountedRoutes() {
			if strings.Contains(route.Path, "/server/auth/oidc/") {
				mounted = append(mounted, route.Method+" "+route.Path)
			}
		}
		var spec struct {
			Paths map[string]json.RawMessage `json:"paths"`
		}
		_ = json.Unmarshal(openAPIResponse.Body.Bytes(), &spec)
		var oidcPaths []string
		for path := range spec.Paths {
			if strings.Contains(path, "oidc") {
				oidcPaths = append(oidcPaths, path)
			}
		}
		t.Fatalf("disabled OIDC routes appeared in the served OpenAPI document: config=%v conditions=%v mounted=%v paths=%v", srv.config.Server.Auth.OIDC.Enabled, externalAuthRouteConditions(srv.config), mounted, oidcPaths)
	}
	srv.config.Server.Auth.OIDC.Enabled = true
	srv.config.Server.Auth.OIDC.Providers = []config.OIDCProvider{{Name: "work", Issuer: "https://idp.example.test", ClientID: "client"}}
	providerResponse = httptest.NewRecorder()
	srv.router.ServeHTTP(providerResponse, publicRequest(http.MethodGet, providerPath))
	if providerResponse.Code == http.StatusNotFound {
		t.Fatal("enabling an OIDC provider after startup left its route unavailable")
	}
	openAPIResponse = httptest.NewRecorder()
	srv.router.ServeHTTP(openAPIResponse, publicRequest(http.MethodGet, "/api/swagger"))
	if !hasOIDCOperation(openAPIResponse.Body.Bytes()) {
		t.Fatal("enabled OIDC route is missing from the served OpenAPI document")
	}
	srv.config.Server.Auth.OIDC.Enabled = false
	providerResponse = httptest.NewRecorder()
	srv.router.ServeHTTP(providerResponse, publicRequest(http.MethodGet, providerPath))
	if providerResponse.Code != http.StatusNotFound {
		t.Fatalf("disabled OIDC route after live change status = %d, want 404", providerResponse.Code)
	}
	openAPIResponse = httptest.NewRecorder()
	srv.router.ServeHTTP(openAPIResponse, publicRequest(http.MethodGet, "/api/swagger"))
	if hasOIDCOperation(openAPIResponse.Body.Bytes()) {
		t.Fatal("disabled OIDC route remained in the served OpenAPI document")
	}
	srv.restoreMaintenance.Store(true)
	maintenanceRequest := httptest.NewRequest(http.MethodGet, cfg.Server.APIBasePath()+"/server/unavailable", nil)
	maintenanceRequest.Host = "caslink.test"
	maintenanceRequest.Header.Set("Accept", "application/json")
	maintenanceResponse := httptest.NewRecorder()
	srv.router.ServeHTTP(maintenanceResponse, maintenanceRequest)
	srv.restoreMaintenance.Store(false)
	if maintenanceResponse.Code != http.StatusServiceUnavailable {
		t.Fatalf("maintenance response status = %d, want %d", maintenanceResponse.Code, http.StatusServiceUnavailable)
	}
	if got := maintenanceResponse.Header().Get("X-Build"); got != srv.buildStamp() {
		t.Errorf("maintenance response X-Build = %q, want %q", got, srv.buildStamp())
	}
	if got := maintenanceResponse.Header().Get("X-Request-Id"); got == "" {
		t.Error("maintenance response is missing its request ID")
	}
	if got := maintenanceResponse.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("maintenance response X-Content-Type-Options = %q, want nosniff", got)
	}
	srv.clusterRemoved.Store(true)
	removedRequest := httptest.NewRequest(http.MethodGet, cfg.Server.APIBasePath()+"/server/unavailable", nil)
	removedResponse := httptest.NewRecorder()
	srv.router.ServeHTTP(removedResponse, removedRequest)
	srv.clusterRemoved.Store(false)
	if removedResponse.Code != http.StatusServiceUnavailable {
		t.Fatalf("removed-node response status = %d, want %d", removedResponse.Code, http.StatusServiceUnavailable)
	}
	if got := removedResponse.Header().Get("X-Build"); got != srv.buildStamp() {
		t.Errorf("removed-node response X-Build = %q, want %q", got, srv.buildStamp())
	}
	if got := removedResponse.Header().Get("X-Request-Id"); got == "" {
		t.Error("removed-node response is missing its request ID")
	}
	if got := removedResponse.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("removed-node response X-Content-Type-Options = %q, want nosniff", got)
	}
	for _, path := range []string{
		"/server/" + cfg.Server.AdminPath + "/billing",
		"/server/" + cfg.Server.AdminPath + "/moderation/orgs",
		"/server/" + cfg.Server.AdminPath + "/moderation/orgs/new",
		"/server/" + cfg.Server.AdminPath + "/moderation/orgs/invites",
		"/server/" + cfg.Server.AdminPath + "/users",
		"/server/" + cfg.Server.AdminPath + "/users/invites",
		"/server/" + cfg.Server.AdminPath + "/users/roles",
		"/server/" + cfg.Server.AdminPath + "/moderation/users",
		"/server/" + cfg.Server.AdminPath + "/moderation/users/1",
	} {
		routeContext := chi.NewRouteContext()
		if !srv.router.Match(routeContext, http.MethodGet, path) {
			t.Errorf("enabled configuration page is not registered: GET %s", path)
		}
	}
	adminAPIBase := strings.TrimRight(cfg.Server.APIBasePath(), "/") + "/server/" + cfg.Server.AdminPath
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/users"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/users/invites"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/users/invites/1/revoke"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/users/roles"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/users/roles/1"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/users/roles/1/delete"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/moderation/users/1/disable"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/moderation/users/1/enable"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/moderation/users/1/delete"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/moderation/users/1/sessions/revoke"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/moderation/users/1/role"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/moderation/users/1/password-reset"},
		{http.MethodPost, "/server/" + cfg.Server.AdminPath + "/moderation/users/1/2fa/disable"},
		{http.MethodGet, adminAPIBase + "/users"},
		{http.MethodPost, adminAPIBase + "/users"},
		{http.MethodGet, adminAPIBase + "/roles"},
		{http.MethodPost, adminAPIBase + "/roles"},
		{http.MethodGet, adminAPIBase + "/roles/1"},
		{http.MethodPatch, adminAPIBase + "/roles/1"},
		{http.MethodDelete, adminAPIBase + "/roles/1"},
		{http.MethodGet, adminAPIBase + "/moderation/users"},
		{http.MethodGet, adminAPIBase + "/moderation/users/1"},
		{http.MethodGet, adminAPIBase + "/users/invites"},
		{http.MethodPost, adminAPIBase + "/users/invites"},
		{http.MethodGet, adminAPIBase + "/users/invites/1"},
		{http.MethodDelete, adminAPIBase + "/users/invites/1"},
		{http.MethodPost, adminAPIBase + "/moderation/users/1/disable"},
		{http.MethodPost, adminAPIBase + "/moderation/users/1/enable"},
		{http.MethodDelete, adminAPIBase + "/moderation/users/1"},
		{http.MethodPost, adminAPIBase + "/moderation/users/1/sessions/revoke"},
		{http.MethodPut, adminAPIBase + "/moderation/users/1/role"},
		{http.MethodPost, adminAPIBase + "/moderation/users/1/password-reset"},
		{http.MethodPost, adminAPIBase + "/moderation/users/1/2fa/disable"},
	} {
		routeContext := chi.NewRouteContext()
		if !srv.router.Match(routeContext, route.method, route.path) {
			t.Errorf("enabled user-management route is not registered: %s %s", route.method, route.path)
		}
	}
	t.Run("root health alias follows live settings", func(t *testing.T) {
		srv.rootHealthAlias.Store(false)
		disabled := httptest.NewRecorder()
		srv.router.ServeHTTP(disabled, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if disabled.Code != http.StatusNotFound {
			t.Fatalf("disabled root health status = %d, want 404", disabled.Code)
		}

		srv.rootHealthAlias.Store(true)
		rootRequest := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		rootRequest.Header.Set("Accept", "text/plain")
		canonicalRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
		canonicalRequest.Header.Set("Accept", "text/plain")
		rootResponse, canonicalResponse := httptest.NewRecorder(), httptest.NewRecorder()
		srv.router.ServeHTTP(rootResponse, rootRequest)
		srv.router.ServeHTTP(canonicalResponse, canonicalRequest)
		if rootResponse.Code != canonicalResponse.Code || rootResponse.Body.String() != canonicalResponse.Body.String() {
			t.Fatalf("root health response differs from canonical handler: root=%d %q canonical=%d %q", rootResponse.Code, rootResponse.Body.String(), canonicalResponse.Code, canonicalResponse.Body.String())
		}
	})
	t.Run("no-JavaScript setup form targets exist in the router", func(t *testing.T) {
		for _, step := range []string{"verify", "account", "token", "config", "security", "services", "complete"} {
			request := httptest.NewRequest(http.MethodGet, "/server/"+srv.adminPath+"/setup?nojs=1&step="+step, nil)
			request.Host = "caslink.test"
			response := httptest.NewRecorder()
			srv.router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("setup step %q page status = %d, want 200", step, response.Code)
			}
			doc, err := xhtml.Parse(strings.NewReader(response.Body.String()))
			if err != nil {
				t.Fatalf("parse setup step %q page: %v", step, err)
			}
			var inspect func(*xhtml.Node)
			inspect = func(node *xhtml.Node) {
				if node.Type == xhtml.ElementNode && node.Data == "form" {
					for _, attr := range node.Attr {
						if attr.Key != "action" {
							continue
						}
						if !srv.router.Match(chi.NewRouteContext(), http.MethodPost, attr.Val) {
							t.Errorf("setup step %q form target %q is not a registered POST route", step, attr.Val)
						}
					}
				}
				for child := node.FirstChild; child != nil; child = child.NextSibling {
					inspect(child)
				}
			}
			inspect(doc)
		}
	})
	t.Run("global page registry composes rendered public and auth pages", func(t *testing.T) {
		registered := make(map[string]routecontract.PageMetadata)
		pages := srv.routeRegistry.PageRegistry().Pages()
		for _, page := range pages {
			registered[page.Path] = page
		}
		mounted := make(map[string]bool)
		for _, route := range srv.routeRegistry.MountedRoutes() {
			mounted[route.Method+" "+route.Path] = true
		}
		for _, route := range []string{
			http.MethodPost + " /users/domains/{domain}/target",
			http.MethodPost + " /orgs/{slug}/domains/{domain}/target",
			http.MethodPost + " /api/v1/users/domains/{domain}/target",
			http.MethodPost + " /api/v1/orgs/{slug}/domains/{domain}/target",
		} {
			if mounted[route] {
				t.Errorf("domain target route is mounted without a declared targetable resource: %s", route)
			}
		}
		for _, page := range pages {
			if !mounted[page.Method+" "+page.Path] {
				t.Errorf("page registry contains an unmounted route: %s %s", page.Method, page.Path)
			}
		}
		if !mounted[http.MethodPost+" /users/security/passkeys/{passkey_id}/revoke"] {
			t.Error("password-confirmed passkey revoke action is not registered")
		}
		for _, path := range []string{
			"/",
			"/server/about", "/server/help", "/server/help/mcp", "/server/preferences", "/server/preferences/sync",
			"/server/contact", "/server/dpo", "/server/federation", "/server/privacy", "/server/terms", "/server/security", "/server/security/policy", "/server/security/thanks",
			"/server/security/thanks", "/server/security/report/{tracking_id}", "/server/dpo",
			"/server/healthz", "/healthz", "/server/docs/swagger", "/server/docs/graphql",
			"/server/auth/login", "/server/auth/register", "/server/auth/invite/user/{token}", "/server/auth/activate/{token}", "/server/auth/invite/server/{token}",
			"/server/auth/password/forgot", "/server/auth/username/forgot", "/server/auth/password/reset/{token}", "/server/auth/2fa",
			"/users", "/users/dashboard", "/users/profile", "/users/consents", "/users/settings", "/users/tokens",
			"/users/security", "/users/security/password", "/users/security/sessions", "/users/security/2fa",
			"/users/security/passkeys", "/users/security/recovery", "/users/settings/notifications", "/users/notifications",
			"/users/urls/{code}", "/users/urls/bulk", "/users/{username}", "/orgs", "/orgs/new",
			"/orgs/{slug}", "/orgs/{slug}/settings", "/orgs/{slug}/tokens", "/orgs/{slug}/members",
			"/orgs/{slug}/members/invite", "/orgs/invite/accept/{token}", "/orgs/{slug}/security/audit",
			"/server/" + srv.adminPath, "/server/" + srv.adminPath + "/setup", "/server/" + srv.adminPath + "/admins",
			"/server/" + srv.adminPath + "/settings", "/server/" + srv.adminPath + "/security/reports/{tracking_id}",
		} {
			if _, exists := registered[path]; !exists {
				t.Errorf("global page registry is missing rendered page %s", path)
			}
		}
		if _, exists := registered["/server/preferences/sync/import"]; exists {
			t.Error("GET import action is incorrectly present in the global page registry")
		}
		if _, exists := registered["/server/preferences/tokens"]; exists {
			t.Error("SERVER preferences must not register the API/HYBRID owner-token page")
		}
		if !registered["/server/preferences"].Exclude {
			t.Error("Preferences hub must be excluded from the sitemap")
		}
		if !registered["/server/contact"].Exclude {
			t.Error("Contact form must be excluded from the sitemap")
		}
		if !registered["/server/security/report/{tracking_id}"].Exclude {
			t.Error("tokenized security report page must be excluded from the sitemap")
		}
		if !registered["/server/"+srv.adminPath+"/settings"].Exclude {
			t.Error("admin pages must be excluded from the sitemap")
		}
	})

	t.Run("help and preferences hubs match the live page registry", func(t *testing.T) {
		pages := srv.routeRegistry.PageRegistry().Pages()
		registeredByHub := map[string][]routecontract.PageMetadata{
			"help":        {},
			"preferences": {},
		}
		registeredPaths := make(map[string]bool)
		for _, page := range pages {
			registeredPaths[page.Method+" "+page.Path] = true
			for hub := range registeredByHub {
				prefix := "/server/" + hub + "/"
				if page.Method == http.MethodGet && strings.HasPrefix(page.Path, prefix) && !strings.Contains(strings.TrimPrefix(page.Path, prefix), "/") {
					registeredByHub[hub] = append(registeredByHub[hub], page)
				}
			}
		}
		for hub := range registeredByHub {
			sort.Slice(registeredByHub[hub], func(i, j int) bool {
				if registeredByHub[hub][i].Order == registeredByHub[hub][j].Order {
					return registeredByHub[hub][i].Path < registeredByHub[hub][j].Path
				}
				return registeredByHub[hub][i].Order < registeredByHub[hub][j].Order
			})
		}

		for hub, expectedPages := range registeredByHub {
			hubPath := "/server/" + hub
			hubResponse := httptest.NewRecorder()
			srv.router.ServeHTTP(hubResponse, publicRequest(http.MethodGet, hubPath))
			if hubResponse.Code != http.StatusOK || !strings.HasPrefix(hubResponse.Header().Get("Content-Type"), "text/html") {
				t.Errorf("GET %s returned %d with content type %q; want HTML 200", hubPath, hubResponse.Code, hubResponse.Header().Get("Content-Type"))
				continue
			}
			doc, err := xhtml.Parse(strings.NewReader(hubResponse.Body.String()))
			if err != nil {
				t.Errorf("parse %s response: %v", hubPath, err)
				continue
			}
			var renderedLinks []string
			var collectHubLinks func(*xhtml.Node, bool)
			collectHubLinks = func(node *xhtml.Node, inHubList bool) {
				if node.Type == xhtml.ElementNode {
					inHubList = inHubList || (node.Data == "ul" && classContains(node, "hub-list"))
					if inHubList && node.Data == "a" {
						for _, attr := range node.Attr {
							if attr.Key == "href" {
								renderedLinks = append(renderedLinks, attr.Val)
							}
						}
					}
				}
				for child := node.FirstChild; child != nil; child = child.NextSibling {
					collectHubLinks(child, inHubList)
				}
			}
			collectHubLinks(doc, false)
			wantLinks := make([]string, 0, len(expectedPages))
			for _, page := range expectedPages {
				wantLinks = append(wantLinks, page.Path)
				response := httptest.NewRecorder()
				srv.router.ServeHTTP(response, publicRequest(http.MethodGet, page.Path))
				if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/html") {
					t.Errorf("registered hub page GET %s returned %d with content type %q; want HTML 200", page.Path, response.Code, response.Header().Get("Content-Type"))
				}
			}
			if !reflect.DeepEqual(renderedLinks, wantLinks) {
				t.Errorf("%s hub links = %v, want each registered direct child once in registry order: %v", hub, renderedLinks, wantLinks)
			}
		}

		apiHelp := httptest.NewRecorder()
		srv.router.ServeHTTP(apiHelp, publicRequest(http.MethodGet, strings.TrimRight(cfg.Server.APIBasePath(), "/")+"/server/help"))
		if apiHelp.Code != http.StatusOK || !strings.HasPrefix(apiHelp.Header().Get("Content-Type"), "application/json") {
			t.Errorf("GET API help returned %d with content type %q; want JSON 200", apiHelp.Code, apiHelp.Header().Get("Content-Type"))
		} else {
			var response struct {
				OK   bool `json:"ok"`
				Data struct {
					Pages []struct {
						Path string `json:"path"`
					} `json:"pages"`
				} `json:"data"`
			}
			if err := json.Unmarshal(apiHelp.Body.Bytes(), &response); err != nil {
				t.Errorf("decode API help response: %v", err)
			} else {
				var helpPaths []string
				for _, page := range response.Data.Pages {
					helpPaths = append(helpPaths, page.Path)
				}
				wantHelpPaths := make([]string, 0, len(registeredByHub["help"]))
				for _, page := range registeredByHub["help"] {
					wantHelpPaths = append(wantHelpPaths, page.Path)
				}
				if !response.OK || !reflect.DeepEqual(helpPaths, wantHelpPaths) {
					t.Errorf("API help page paths = %v (ok=%t), want each registered help page once in registry order: %v", helpPaths, response.OK, wantHelpPaths)
				}
			}
		}

		declaredActions := map[string]bool{
			http.MethodGet + " /server/preferences/sync/import": true,
		}
		for _, route := range srv.routeRegistry.MountedRoutes() {
			if route.Method != http.MethodGet || (!strings.HasPrefix(route.Path, "/server/help/") && !strings.HasPrefix(route.Path, "/server/preferences/")) {
				continue
			}
			key := route.Method + " " + route.Path
			if !registeredPaths[key] && !declaredActions[key] {
				t.Errorf("mounted hub GET route %s is neither a registered page nor a PART 16 action route", key)
			}
		}
	})

	for _, path := range []string{
		"/server/about", "/server/help", "/server/contact", "/server/dpo", "/server/federation", "/server/privacy", "/server/terms",
		"/server/security", "/server/security/policy", "/server/security/thanks", "/server/help/mcp", "/server/preferences", "/server/preferences/sync",
		"/server/auth/login", "/server/auth/register", "/server/auth/password/forgot", "/server/auth/username/forgot",
		"/server/auth/password/reset/test-token", "/server/auth/verify/test-token",
		"/server/auth/2fa",
		"/server/docs/swagger", "/server/docs/graphql", "/healthz", "/server/healthz", "/api/v1/server/healthz", "/api/v1/server/healthz.txt",
		"/robots.txt", "/sitemap.xml",
	} {
		t.Run(path, func(t *testing.T) {
			request := publicRequest(http.MethodGet, path)
			request.Host = "caslink.test"
			response := httptest.NewRecorder()
			srv.router.ServeHTTP(response, request)
			invalidVerificationLink := path == "/server/auth/verify/test-token"
			if (response.Code == http.StatusNotFound && !invalidVerificationLink) || response.Code >= http.StatusInternalServerError {
				t.Fatalf("GET %s returned %d: %s", path, response.Code, response.Body.String())
			}
			if isConformancePage(path) && strings.HasPrefix(response.Header().Get("Content-Type"), "text/html") {
				assertPublicPageConformance(t, srv.router, path, response.Body.String())
			}
		})
	}

	t.Run("recovery submission is POST-only", func(t *testing.T) {
		request := publicRequest(http.MethodGet, "/server/auth/recovery/use")
		response := httptest.NewRecorder()
		srv.router.ServeHTTP(response, request)
		if response.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET recovery submission returned %d, want 405", response.Code)
		}
	})

	t.Run("MCP routes accept POST only", func(t *testing.T) {
		for _, path := range []string{"/api/mcp", "/mcp", "/api/v1/server/mcp"} {
			request := publicRequest(http.MethodGet, path)
			response := httptest.NewRecorder()
			srv.router.ServeHTTP(response, request)
			if response.Code != http.StatusMethodNotAllowed && response.Code != http.StatusNotFound {
				t.Errorf("GET %s status = %d, want %d or %d", path, response.Code, http.StatusMethodNotAllowed, http.StatusNotFound)
			}

			request = publicRequest(http.MethodPost, path)
			request.Body = io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			request.Header.Set("Content-Type", "application/json")
			response = httptest.NewRecorder()
			srv.router.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Errorf("unauthenticated POST %s status = %d, want %d", path, response.Code, http.StatusUnauthorized)
			}
		}
	})

	t.Run("user and organization API collection routes omit trailing slashes", func(t *testing.T) {
		for _, path := range []string{"/api/v1/users", "/api/v1/orgs"} {
			request := publicRequest(http.MethodGet, path)
			response := httptest.NewRecorder()
			srv.router.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Errorf("GET %s returned %d, want 401 from the canonical unauthenticated collection route", path, response.Code)
			}
			routeContext := chi.NewRouteContext()
			if !srv.router.Match(routeContext, http.MethodGet, path) {
				t.Errorf("router Match does not recognize %s", path)
			}
		}
	})

	t.Run("admin user API is mounted at the configured admin path", func(t *testing.T) {
		path := cfg.Server.APIBasePath() + "/server/" + cfg.Server.AdminPath + "/users"
		if !srv.router.Match(chi.NewRouteContext(), http.MethodGet, path) {
			t.Fatalf("GET %s is not registered", path)
		}
		request := publicRequest(http.MethodGet, path)
		response := httptest.NewRecorder()
		srv.router.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s returned %d, want 401", path, response.Code)
		}
	})

	t.Run("admin cluster node APIs are mounted behind admin bearer auth", func(t *testing.T) {
		base := cfg.Server.APIBasePath() + "/server/" + cfg.Server.AdminPath
		for _, route := range []struct {
			method string
			path   string
			body   string
		}{
			{method: http.MethodGet, path: base + "/nodes"},
			{method: http.MethodPost, path: base + "/nodes/tokens", body: `{}`},
			{method: http.MethodGet, path: base + "/nodes/node-id"},
		} {
			if !srv.router.Match(chi.NewRouteContext(), route.method, route.path) {
				t.Errorf("%s %s is not registered", route.method, route.path)
				continue
			}
			request := publicRequest(route.method, route.path)
			request.Body = io.NopCloser(strings.NewReader(route.body))
			response := httptest.NewRecorder()
			srv.router.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Errorf("unauthenticated %s %s returned %d, want 401", route.method, route.path, response.Code)
			}
		}
	})

	t.Run("static user pages are not shadowed by the public profile route", func(t *testing.T) {
		for _, path := range []string{"/users/dashboard", "/users/billing", "/users/profile", "/users/consents", "/users/data/export", "/users/settings", "/users/notifications", "/users/security", "/users/domains", "/users/tokens", "/orgs/new", "/orgs/invite/accept/test-token"} {
			request := publicRequest(http.MethodGet, path)
			response := httptest.NewRecorder()
			srv.router.ServeHTTP(response, request)
			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
				t.Errorf("GET %s returned %d with Location %q; want authenticated-route redirect", path, response.Code, response.Header().Get("Location"))
			}
		}
	})

	t.Run("federation publishing uses the user API scope", func(t *testing.T) {
		userPath := "/api/v1/users/urls/example-code/federation"
		if !srv.router.Match(chi.NewRouteContext(), http.MethodPost, userPath) {
			t.Fatalf("POST %s is not registered", userPath)
		}
		if srv.router.Match(chi.NewRouteContext(), http.MethodPost, "/api/v1/orgs/urls/example-code/federation") {
			t.Fatal("federation publishing is still registered under the organization API scope")
		}
		request := publicRequest(http.MethodPost, userPath)
		request.Body = io.NopCloser(strings.NewReader(`{"published":true}`))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		srv.router.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated federation publication status = %d, want %d", response.Code, http.StatusUnauthorized)
		}
	})

	t.Run("API and internal route contract matches router and OpenAPI", func(t *testing.T) {
		assertAPIRouteContract(t, srv, cfg)
	})

	t.Run("consent route requires csrf while preserving banner choices", func(t *testing.T) {
		if err := srv.store.EnsureGeneratedAppSecrets(context.Background()); err != nil {
			t.Fatal(err)
		}
		csrfKey, _, err := srv.store.CSRFTokenSecrets(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		csrf, err := newCSRFToken(csrfKey)
		if err != nil {
			t.Fatal(err)
		}
		for _, choice := range []string{"accept", "decline"} {
			form := url.Values{"choice": {choice}, "redirect": {"/server/privacy"}, csrfFormField: {csrf}}
			request := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			origin := "http://caslink.test"
			request.Header.Set("Origin", origin)
			request.Host = strings.TrimPrefix(origin, "http://")
			request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
			response := httptest.NewRecorder()
			srv.router.ServeHTTP(response, request)
			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/privacy" {
				t.Fatalf("choice %q: status=%d location=%q, want redirect to privacy", choice, response.Code, response.Header().Get("Location"))
			}
			foundConsent := false
			for _, cookie := range response.Result().Cookies() {
				if cookie.Name == "cookie_consent" {
					foundConsent = true
				}
			}
			if !foundConsent {
				t.Errorf("choice %q did not store consent", choice)
			}
		}

		form := url.Values{"choice": {"accept"}}
		request := publicRequest(http.MethodPost, "/server/consent")
		request.Body = io.NopCloser(strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		srv.router.ServeHTTP(response, request)
		if response.Code != http.StatusForbidden {
			t.Fatalf("missing CSRF token status=%d, want %d", response.Code, http.StatusForbidden)
		}
	})
	t.Run("privacy page exposes CSRF token for anonymous preference saves", func(t *testing.T) {
		request := publicRequest(http.MethodGet, "/server/privacy")
		response := httptest.NewRecorder()
		srv.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("GET privacy status=%d, want 200", response.Code)
		}
		var token string
		for _, cookie := range response.Result().Cookies() {
			if cookie.Name == csrfCookieName {
				token = cookie.Value
			}
		}
		if token == "" || !strings.Contains(response.Body.String(), `name="csrf_token" value="`+token+`"`) {
			t.Fatal("privacy page did not expose the issued CSRF token in its form")
		}
	})
}

func TestServerOmitsFederationRoutesWhenFeatureIsDisabled(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"config", "data", "logs", "backups"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatalf("create %s directory: %v", name, err)
		}
	}
	cfg := config.DefaultConfig()
	cfg.Server.FQDN = "caslink.test"
	cfg.Server.Domains = []string{"caslink.test"}
	cfg.Server.Mode = "development"
	cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	configDir := filepath.Join(root, "config")
	if err := config.SetSecretConfigValues(configDir, map[string]any{
		"security.encryption_key":         cfg.Server.Security.EncryptionKey,
		"security.encryption_key_version": 1,
	}); err != nil {
		t.Fatal(err)
	}
	srv, err := New(cfg, mode.Development, filepath.Join(root, "data"), filepath.Join(root, "logs"), "", (*logger.Logger)(nil), "test", "test-commit", "test-date", "", configDir, filepath.Join(root, "backups"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Stop() })
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/federation/announcements"},
		{http.MethodPost, "/api/v1/users/urls/example/federation"},
		{http.MethodPost, "/users/urls/example/federation"},
	} {
		if srv.router.Match(chi.NewRouteContext(), route.method, route.path) {
			t.Errorf("federation route %s %s is mounted while federation is disabled", route.method, route.path)
		}
	}
}

func assertAPIRouteContract(t *testing.T, srv *Server, cfg *config.ServerConfig) {
	t.Helper()
	projectRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	aiBytes, err := os.ReadFile(filepath.Join(projectRoot, "AI.md"))
	if err != nil {
		t.Fatalf("read AI.md route contract: %v", err)
	}
	ideaBytes, err := os.ReadFile(filepath.Join(projectRoot, "IDEA.md"))
	if err != nil {
		t.Fatalf("read IDEA.md route inventory: %v", err)
	}
	options := routecontract.Options{
		APIVersion: cfg.Server.APIVersion,
		AdminPath:  cfg.Server.AdminPath,
		ScopeBases: map[string]string{
			"admin": cfg.Server.APIBasePath() + "/server/" + cfg.Server.AdminPath + "/agents",
			"user":  cfg.Server.APIBasePath() + "/users/agents",
			"org":   cfg.Server.APIBasePath() + "/orgs/{slug}/agents",
		},
		InternalPrefixes: []string{cfg.Server.APIBasePath() + "/internal/", "/api/internal/", "/internal/", "/tor/control/"},
	}
	allTemplateRoutes, err := routecontract.ParseTemplate(string(aiBytes), options)
	if err != nil {
		t.Fatalf("parse AI.md route tables: %v", err)
	}
	options.EnabledOptional = map[string]bool{"agent": false}
	for _, route := range allTemplateRoutes {
		if !route.Optional {
			continue
		}
		if route.Condition == "" {
			t.Fatalf("optional template route %s %s does not name its mount condition", route.Method, route.Path)
		}
		if _, seen := options.EnabledOptional[route.Condition]; seen {
			continue
		}
		var enabled bool
		var found bool
		if strings.HasPrefix(route.Condition, "server.") || strings.HasPrefix(route.Condition, "ssl.") || route.Condition == "debug" {
			enabled, found = configConditionEnabled(cfg, route.Condition)
		} else {
			enabled, found = ideaCapabilityEnabled(string(ideaBytes), route.Condition), true
		}
		if !found {
			t.Fatalf("cannot resolve optional route condition %q against server configuration or IDEA.md", route.Condition)
		}
		options.EnabledOptional[route.Condition] = enabled
	}
	templateRoutes, err := routecontract.ParseTemplate(string(aiBytes), options)
	if err != nil {
		t.Fatalf("parse enabled AI.md route tables: %v", err)
	}
	projectOptions := options
	projectOptions.EnabledOptional = nil
	allProjectRoutes, err := routecontract.ParseIDEA(string(ideaBytes), projectOptions)
	if err != nil {
		t.Fatalf("parse all IDEA.md API routes: %v", err)
	}
	allProjectPageRoutes, err := routecontract.ParseIDEAPageRoutes(string(ideaBytes), projectOptions)
	if err != nil {
		t.Fatalf("parse all IDEA.md page routes: %v", err)
	}
	for _, route := range append(allProjectRoutes, allProjectPageRoutes...) {
		if !route.Optional || route.Condition == "" {
			continue
		}
		if _, resolved := options.EnabledOptional[route.Condition]; resolved {
			continue
		}
		var enabled bool
		if strings.HasPrefix(route.Condition, "server.") || strings.HasPrefix(route.Condition, "ssl.") || route.Condition == "debug" {
			var found bool
			enabled, found = configConditionEnabled(cfg, route.Condition)
			if !found {
				t.Fatalf("cannot resolve optional IDEA.md route condition %q against server configuration", route.Condition)
			}
		} else {
			enabled = ideaCapabilityEnabled(string(ideaBytes), route.Condition)
		}
		options.EnabledOptional[route.Condition] = enabled
	}
	projectRoutes, err := routecontract.ParseIDEA(string(ideaBytes), options)
	if err != nil {
		t.Fatalf("parse IDEA.md API routes: %v", err)
	}
	projectPageRoutes, err := routecontract.ParseIDEAPageRoutes(string(ideaBytes), options)
	if err != nil {
		t.Fatalf("parse IDEA.md page routes: %v", err)
	}
	contractRoutes := append(append(templateRoutes, projectRoutes...), projectPageRoutes...)

	var registered []routecontract.Route
	if err := chi.Walk(srv.router, func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method == "*" {
			method = "ALL"
		}
		registered = append(registered, routecontract.Route{Method: method, Path: path, Class: routecontract.Classify(path, options), Prefix: method == "ALL" && strings.HasSuffix(path, "/*")})
		return nil
	}); err != nil {
		t.Fatalf("walk registered routes: %v", err)
	}
	for _, route := range allTemplateRoutes {
		if !route.Optional || routecontract.ConditionForPath(route.Path) == "" {
			continue
		}
		probePath := strings.ReplaceAll(route.Path, "{}", "provider-test")
		if !srv.router.Match(chi.NewRouteContext(), route.Method, probePath) {
			t.Errorf("conditional provider route %s is missing from the registered route superset", routeContractKey(route.Method, route.Path))
		}
	}
	activeRegistered := make([]routecontract.Route, 0, len(registered))
	for _, route := range registered {
		condition := routecontract.ConditionForPath(route.Path)
		if condition != "" {
			if enabled, found := configConditionEnabled(cfg, condition); !found || !enabled {
				continue
			}
		}
		activeRegistered = append(activeRegistered, route)
	}
	openAPIRequest := httptest.NewRequest(http.MethodGet, "/api/swagger", nil)
	openAPIRequest.Host = cfg.Server.Domains[0]
	openAPIResponse := httptest.NewRecorder()
	srv.router.ServeHTTP(openAPIResponse, openAPIRequest)
	if openAPIResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/swagger status = %d, want 200", openAPIResponse.Code)
	}
	var spec struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(openAPIResponse.Body.Bytes(), &spec); err != nil {
		t.Fatalf("decode served OpenAPI document: %v", err)
	}
	if spec.Paths == nil {
		t.Fatal("served OpenAPI document has no paths object")
	}
	var openAPIRoutes []routecontract.Route
	for path, methods := range spec.Paths {
		for method := range methods {
			method = strings.ToUpper(method)
			switch method {
			case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
				fullPath := path
				// Root aliases carry an OpenAPI servers override so clients call
				// the unversioned path directly. Preserve that route when comparing
				// the published spec with AI.md's route inventory.
				var operation struct {
					Servers []struct {
						URL string `json:"url"`
					} `json:"servers"`
				}
				rawOperation := methods[strings.ToLower(method)]
				if len(rawOperation) > 0 && string(rawOperation) != "null" {
					if err := json.Unmarshal(rawOperation, &operation); err != nil {
						t.Fatalf("decode OpenAPI operation %s %s: %v", method, path, err)
					}
				}
				rootAlias := false
				for _, server := range operation.Servers {
					if server.URL == "/" {
						rootAlias = true
						break
					}
				}
				if !rootAlias && path != "/api/mcp" && path != "/mcp" {
					fullPath = strings.TrimSuffix(cfg.Server.APIBasePath(), "/") + "/" + strings.TrimPrefix(path, "/")
				}
				openAPIRoutes = append(openAPIRoutes, routecontract.Route{Method: method, Path: fullPath, Class: routecontract.Classify(fullPath, options)})
			}
		}
	}
	pageRegistryRoutes := srv.routeRegistry.PageRegistry().Routes()
	if err := routecontract.Compare(contractRoutes, activeRegistered, openAPIRoutes, pageRegistryRoutes); err != nil {
		t.Fatal(err)
	}
	assertGETHeadParity(t, srv, activeRegistered, contractRoutes)
	assertAuthorizedAdminGETHeadParity(t, srv)
	assertAuthorizedUserGETHeadParity(t, srv)
	assertRoutePrefixesCovered(t, contractRoutes, activeRegistered)
	for _, route := range pageRegistryRoutes {
		if !hasEquivalentRoute(route, contractRoutes) {
			t.Errorf("%s is a rendered page but missing from AI.md or IDEA.md", routeContractKey(route.Method, route.Path))
		}
	}

	openAPIKeys := routeContractKeys(openAPIRoutes)
	for _, route := range contractRoutes {
		if route.Class != routecontract.Page || route.Prefix {
			continue
		}
		key := routeContractKey(route.Method, route.Path)
		if !hasEquivalentRoute(route, activeRegistered) {
			t.Errorf("%s is a PAGE route in AI.md or IDEA.md but missing from the router", key)
		}
		if _, exists := openAPIKeys[key]; exists {
			t.Errorf("%s is a PAGE route in AI.md or IDEA.md but unexpectedly present in OpenAPI", key)
		}
	}
}

func assertAuthorizedAdminGETHeadParity(t *testing.T, srv *Server) {
	t.Helper()
	auth := service.NewAuthService(srv.store)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.store.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatalf("initialize session signing secret for authenticated GET/HEAD parity: %v", err)
	}
	if err := auth.CreatePrimaryAdmin(ctx, "head-parity-admin", "Correct-Horse-Battery-72!", "head-parity@example.test"); err != nil {
		t.Fatalf("create administrator for authenticated GET/HEAD parity: %v", err)
	}
	admin, err := auth.GetAdminByUsername(ctx, "head-parity-admin")
	if err != nil {
		t.Fatalf("load administrator for authenticated GET/HEAD parity: %v", err)
	}
	sessionID, err := auth.CreateSession(ctx, admin.ID, false)
	if err != nil {
		t.Fatalf("create administrator session for authenticated GET/HEAD parity: %v", err)
	}
	signedSession, err := auth.SignSessionCookie(ctx, "admin", sessionID)
	if err != nil {
		t.Fatalf("sign administrator session for authenticated GET/HEAD parity: %v", err)
	}
	moderatedUser, err := auth.RegisterUser(ctx, "head-parity-mira", "head-parity-mira@example.test", "Correct-Horse-Battery-72!")
	if err != nil {
		t.Fatalf("create moderation user for authenticated GET/HEAD parity: %v", err)
	}
	const reportID = "sec_abcdef0123456789"
	reportKey, err := appcrypto.DecodeKey(srv.config.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		t.Fatalf("decode report encryption key for authenticated GET/HEAD parity: %v", err)
	}
	reportBody, err := appcrypto.EncryptGCM(reportKey, []byte(`{"summary":"valid dynamic route fixture"}`))
	if err != nil {
		t.Fatalf("encrypt report fixture for authenticated GET/HEAD parity: %v", err)
	}
	if err := srv.store.InsertSecurityReport(store.SecurityReport{
		TrackingID: reportID, IDWindow: 1, Severity: "high", Component: "server", Status: "received",
		BodyEncrypted: reportBody, BodyAlgorithm: "aes-256-gcm",
	}); err != nil {
		t.Fatalf("insert security report fixture for authenticated GET/HEAD parity: %v", err)
	}

	path := "/server/" + srv.adminPath
	primaryHost := ""
	if len(srv.config.Server.Domains) > 0 {
		primaryHost = srv.config.Server.Domains[0]
	}
	request := func(method string) *http.Request {
		req := httptest.NewRequest(method, path, nil)
		req.Host = primaryHost
		req.RemoteAddr = "198.51.100.251:1234"
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName("admin"), Value: signedSession})
		return req
	}
	getResponse := httptest.NewRecorder()
	srv.router.ServeHTTP(getResponse, request(http.MethodGet))
	if getResponse.Code != http.StatusOK {
		t.Fatalf("authenticated GET %s status = %d, want 200", path, getResponse.Code)
	}
	stateCtx, cancelState := context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := srv.store.ServerDB.ExecContext(stateCtx, `UPDATE admin_sessions SET last_active=? WHERE id=?`, time.Now().Unix()-1, sessionID); err != nil {
		cancelState()
		t.Fatalf("prepare administrator activity state for HEAD mutation check: %v", err)
	}
	cancelState()
	afterGet := serverDatabaseState(t, srv)
	headResponse := httptest.NewRecorder()
	srv.router.ServeHTTP(headResponse, request(http.MethodHead))
	afterHead := serverDatabaseState(t, srv)
	if changedTables := serverDatabaseStateChanges(afterGet, afterHead); len(changedTables) > 0 {
		t.Errorf("authenticated GET/HEAD %s changed persistent database tables: %s", path, strings.Join(changedTables, ", "))
	}
	if headResponse.Code != getResponse.Code {
		t.Errorf("authenticated HEAD %s status = %d; GET status = %d", path, headResponse.Code, getResponse.Code)
	}
	for _, name := range []string{"Content-Type", "Content-Length", "Cache-Control", "ETag", "Last-Modified", "Location", "Vary", "WWW-Authenticate"} {
		want := getResponse.Header().Get(name)
		if name == "Content-Length" && want == "" && getResponse.Body.Len() > 0 {
			want = strconv.Itoa(getResponse.Body.Len())
		}
		if got := headResponse.Header().Get(name); got != want {
			t.Errorf("authenticated HEAD %s %s = %q; GET = %q", path, name, got, want)
		}
	}
	if headResponse.Body.Len() != 0 {
		t.Errorf("authenticated HEAD %s returned %d body bytes", path, headResponse.Body.Len())
	}
	if cookies := headResponse.Header().Values("Set-Cookie"); len(cookies) != 0 {
		t.Errorf("authenticated HEAD %s set cookies: %q", path, cookies)
	}

	for _, protectedPath := range []string{
		path + "/head-parity-admin/profile",
		path + "/head-parity-admin/preferences",
		path + "/head-parity-admin/notifications",
		path + "/head-parity-admin/profile/security",
		path + "/moderation/users/" + strconv.FormatInt(moderatedUser.ID, 10),
		path + "/security/reports/" + reportID,
	} {
		makeRequest := func(method string) *http.Request {
			req := httptest.NewRequest(method, protectedPath, nil)
			req.Host = primaryHost
			req.RemoteAddr = "198.51.100.251:1234"
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName("admin"), Value: signedSession})
			return req
		}
		get := httptest.NewRecorder()
		srv.router.ServeHTTP(get, makeRequest(http.MethodGet))
		if get.Code != http.StatusOK {
			t.Errorf("authenticated GET %s status = %d, want 200", protectedPath, get.Code)
			continue
		}
		beforeHead := serverDatabaseState(t, srv)
		head := httptest.NewRecorder()
		srv.router.ServeHTTP(head, makeRequest(http.MethodHead))
		afterHead := serverDatabaseState(t, srv)
		if changedTables := serverDatabaseStateChanges(beforeHead, afterHead); len(changedTables) > 0 {
			t.Errorf("authenticated HEAD %s changed persistent database tables: %s", protectedPath, strings.Join(changedTables, ", "))
		}
		if head.Code != get.Code {
			t.Errorf("authenticated HEAD %s status = %d; GET status = %d", protectedPath, head.Code, get.Code)
		}
		for _, name := range []string{"Content-Type", "Content-Length", "Cache-Control", "ETag", "Last-Modified", "Location", "Vary", "WWW-Authenticate"} {
			want := get.Header().Get(name)
			if name == "Content-Length" && want == "" && get.Body.Len() > 0 {
				want = strconv.Itoa(get.Body.Len())
			}
			if got := head.Header().Get(name); got != want {
				t.Errorf("authenticated HEAD %s %s = %q; GET = %q", protectedPath, name, got, want)
			}
		}
		if head.Body.Len() != 0 {
			t.Errorf("authenticated HEAD %s returned %d body bytes", protectedPath, head.Body.Len())
		}
		if cookies := head.Header().Values("Set-Cookie"); len(cookies) != 0 {
			t.Errorf("authenticated HEAD %s set cookies: %q", protectedPath, cookies)
		}
	}

	seenAdminPages := map[string]struct{}{
		path:                                         {},
		path + "/head-parity-admin/profile":          {},
		path + "/head-parity-admin/preferences":      {},
		path + "/head-parity-admin/notifications":    {},
		path + "/head-parity-admin/profile/security": {},
	}
	for _, route := range srv.routeRegistry.PageRegistry().Routes() {
		if route.Method != http.MethodGet || route.Path != path && !strings.HasPrefix(route.Path, path+"/") || strings.Contains(route.Path, "{") {
			continue
		}
		if _, exists := seenAdminPages[route.Path]; exists {
			continue
		}
		seenAdminPages[route.Path] = struct{}{}
		makeRequest := func(method string) *http.Request {
			req := httptest.NewRequest(method, route.Path, nil)
			req.Host = primaryHost
			req.RemoteAddr = "192.0.2.2:1234"
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName("admin"), Value: signedSession})
			return req
		}
		get := httptest.NewRecorder()
		srv.router.ServeHTTP(get, makeRequest(http.MethodGet))
		beforeHead := serverDatabaseState(t, srv)
		head := httptest.NewRecorder()
		srv.router.ServeHTTP(head, makeRequest(http.MethodHead))
		afterHead := serverDatabaseState(t, srv)
		if changedTables := serverDatabaseStateChanges(beforeHead, afterHead); len(changedTables) > 0 {
			t.Errorf("authenticated HEAD %s changed persistent database tables: %s", route.Path, strings.Join(changedTables, ", "))
		}
		if head.Code != get.Code {
			t.Errorf("authenticated HEAD %s status = %d; GET status = %d", route.Path, head.Code, get.Code)
		}
		for _, name := range []string{"Content-Type", "Content-Length", "Cache-Control", "ETag", "Last-Modified", "Location", "Content-Disposition", "Vary", "WWW-Authenticate"} {
			want := get.Header().Get(name)
			if name == "Content-Length" && want == "" && get.Body.Len() > 0 {
				want = strconv.Itoa(get.Body.Len())
			}
			if got := head.Header().Get(name); got != want {
				t.Errorf("authenticated HEAD %s %s = %q; GET = %q", route.Path, name, got, want)
			}
		}
		if head.Body.Len() != 0 {
			t.Errorf("authenticated HEAD %s returned %d body bytes", route.Path, head.Body.Len())
		}
		if cookies := head.Header().Values("Set-Cookie"); len(cookies) != 0 {
			t.Errorf("authenticated HEAD %s set cookies: %q", route.Path, cookies)
		}
	}

	expiredSessionCtx, cancelExpiredSession := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelExpiredSession()
	expiredSessionID, err := auth.CreateSession(expiredSessionCtx, admin.ID, false)
	if err != nil {
		t.Fatalf("create expired administrator session for HEAD parity: %v", err)
	}
	expiredSessionRowID, err := auth.SessionIDFromCookie(expiredSessionCtx, "admin", expiredSessionID)
	if err != nil {
		t.Fatalf("resolve expired administrator session for HEAD parity: %v", err)
	}
	expiredSession, err := auth.SignSessionCookie(expiredSessionCtx, "admin", expiredSessionID)
	if err != nil {
		t.Fatalf("sign expired administrator session for HEAD parity: %v", err)
	}
	stateCtx, cancelState = context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := srv.store.ServerDB.ExecContext(stateCtx, `UPDATE admin_sessions SET last_active=? WHERE id=?`, time.Now().Add(-48*time.Hour).Unix(), expiredSessionRowID); err != nil {
		cancelState()
		t.Fatalf("expire administrator session for HEAD parity: %v", err)
	}
	cancelState()
	beforeExpiredHead := serverDatabaseState(t, srv)
	expiredHeadRequest := httptest.NewRequest(http.MethodHead, path, nil)
	expiredHeadRequest.Host = primaryHost
	expiredHeadRequest.RemoteAddr = "198.51.100.251:1234"
	expiredHeadRequest.AddCookie(&http.Cookie{Name: auth.SessionCookieName("admin"), Value: expiredSession})
	expiredHeadResponse := httptest.NewRecorder()
	srv.router.ServeHTTP(expiredHeadResponse, expiredHeadRequest)
	afterExpiredHead := serverDatabaseState(t, srv)
	if changedTables := serverDatabaseStateChanges(beforeExpiredHead, afterExpiredHead); len(changedTables) > 0 {
		t.Errorf("HEAD %s with an expired session changed persistent database tables: %s", path, strings.Join(changedTables, ", "))
	}
	if expiredHeadResponse.Code != http.StatusSeeOther || expiredHeadResponse.Body.Len() != 0 || len(expiredHeadResponse.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("expired-session HEAD response = status %d, body %d bytes, cookies %q; want 303, no body, no cookies", expiredHeadResponse.Code, expiredHeadResponse.Body.Len(), expiredHeadResponse.Header().Values("Set-Cookie"))
	}
}

func assertAuthorizedUserGETHeadParity(t *testing.T, srv *Server) {
	t.Helper()
	auth := service.NewAuthService(srv.store)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.store.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatalf("initialize session signing secret for user GET/HEAD parity: %v", err)
	}
	user, err := auth.RegisterUser(ctx, "head-parity-user", "head-parity-user@example.test", "Correct-Horse-Battery-72!")
	if err != nil {
		t.Fatalf("create user for authenticated GET/HEAD parity: %v", err)
	}
	managedURL, err := service.NewURLService(srv.store).CreateURLForUser(ctx, user.ID, &model.CreateURLRequest{LongURL: "https://example.test/head-parity"})
	if err != nil {
		t.Fatalf("create managed URL for authenticated GET/HEAD parity: %v", err)
	}
	organization, err := service.NewOrgService(srv.store).CreateOrganization(ctx, user.ID, "Head Parity Organization", "head-parity-org")
	if err != nil {
		t.Fatalf("create organization for authenticated GET/HEAD parity: %v", err)
	}
	apiToken, err := service.NewTokenService(srv.store).CreateToken(ctx, user.ID, "user", "head-parity", []string{"global"}, nil)
	if err != nil {
		t.Fatalf("create user API token for authenticated GET/HEAD parity: %v", err)
	}
	sessionID, err := auth.CreateUserSession(ctx, user.ID, false)
	if err != nil {
		t.Fatalf("create user session for authenticated GET/HEAD parity: %v", err)
	}
	signedSession, err := auth.SignSessionCookie(ctx, "user", sessionID)
	if err != nil {
		t.Fatalf("sign user session for authenticated GET/HEAD parity: %v", err)
	}
	path := "/users/settings"
	request := func(method string) *http.Request {
		req := httptest.NewRequest(method, path, nil)
		req.Host = srv.config.Server.Domains[0]
		req.RemoteAddr = "198.51.100.250:1234"
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName("user"), Value: signedSession})
		return req
	}
	getResponse := httptest.NewRecorder()
	srv.router.ServeHTTP(getResponse, request(http.MethodGet))
	if getResponse.Code != http.StatusOK {
		t.Fatalf("authenticated GET %s status = %d, want 200", path, getResponse.Code)
	}
	stateCtx, cancelState := context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := srv.store.UsersDB.ExecContext(stateCtx, `UPDATE user_sessions SET last_active=? WHERE id=?`, time.Now().Unix()-1, sessionID); err != nil {
		cancelState()
		t.Fatalf("prepare user activity state for HEAD mutation check: %v", err)
	}
	cancelState()
	beforeHead := serverDatabaseState(t, srv)
	headResponse := httptest.NewRecorder()
	srv.router.ServeHTTP(headResponse, request(http.MethodHead))
	afterHead := serverDatabaseState(t, srv)
	if changedTables := serverDatabaseStateChanges(beforeHead, afterHead); len(changedTables) > 0 {
		t.Errorf("authenticated GET/HEAD %s changed persistent database tables: %s", path, strings.Join(changedTables, ", "))
	}
	if headResponse.Code != getResponse.Code {
		t.Errorf("authenticated HEAD %s status = %d; GET status = %d", path, headResponse.Code, getResponse.Code)
	}
	for _, name := range []string{"Content-Type", "Content-Length", "Cache-Control", "ETag", "Last-Modified", "Location", "Vary", "WWW-Authenticate"} {
		want := getResponse.Header().Get(name)
		if name == "Content-Length" && want == "" && getResponse.Body.Len() > 0 {
			want = strconv.Itoa(getResponse.Body.Len())
		}
		if got := headResponse.Header().Get(name); got != want {
			t.Errorf("authenticated HEAD %s %s = %q; GET = %q", path, name, got, want)
		}
	}
	if headResponse.Body.Len() != 0 {
		t.Errorf("authenticated HEAD %s returned %d body bytes", path, headResponse.Body.Len())
	}
	if cookies := headResponse.Header().Values("Set-Cookie"); len(cookies) != 0 {
		t.Errorf("authenticated HEAD %s set cookies: %q", path, cookies)
	}

	// Public profile and organization reads do not consume an optional Bearer token.
	userAndOrgPaths := []struct {
		path            string
		expectsTokenUse bool
	}{
		{path: "/users/" + user.Username},
		{path: "/users/urls/" + managedURL.ShortCode},
		{path: srv.config.Server.APIBasePath() + "/users/settings", expectsTokenUse: true},
		{path: srv.config.Server.APIBasePath() + "/users/" + user.Username},
		{path: "/orgs/" + organization.Slug},
		{path: srv.config.Server.APIBasePath() + "/orgs/" + organization.Slug},
		{path: srv.config.Server.APIBasePath() + "/orgs/" + organization.Slug + "/members"},
		{path: "/orgs/" + organization.Slug + "/settings"},
		{path: "/orgs/" + organization.Slug + "/tokens"},
		{path: "/orgs/" + organization.Slug + "/members"},
		{path: "/orgs/" + organization.Slug + "/members/invite"},
		{path: "/orgs/" + organization.Slug + "/security"},
		{path: "/orgs/" + organization.Slug + "/security/sessions"},
		{path: "/orgs/" + organization.Slug + "/security/audit"},
	}
	for _, targetRoute := range userAndOrgPaths {
		target := targetRoute.path
		makeUserRequest := func(method string) *http.Request {
			req := httptest.NewRequest(method, target, nil)
			req.Host = srv.config.Server.Domains[0]
			req.RemoteAddr = "198.51.100.249:1234"
			if strings.HasPrefix(target, srv.config.Server.APIBasePath()+"/") {
				req.Header.Set("Authorization", "Bearer "+apiToken)
			} else {
				req.AddCookie(&http.Cookie{Name: auth.SessionCookieName("user"), Value: signedSession})
			}
			return req
		}
		get := httptest.NewRecorder()
		if targetRoute.expectsTokenUse {
			if _, err := srv.store.UsersDB.ExecContext(ctx, `UPDATE tokens SET last_used_at=NULL WHERE name='head-parity' AND owner_id=?`, user.ID); err != nil {
				t.Fatalf("reset API token activity before GET %s: %v", target, err)
			}
		}
		srv.router.ServeHTTP(get, makeUserRequest(http.MethodGet))
		if get.Code != http.StatusOK {
			matched := srv.router.Find(chi.NewRouteContext(), http.MethodGet, target)
			t.Fatalf("GET %s status = %d, matched route %q, body=%s", target, get.Code, matched, get.Body.String())
		}
		if targetRoute.expectsTokenUse {
			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				var lastUsed sql.NullTime
				if err := srv.store.UsersDB.QueryRowContext(ctx, `SELECT last_used_at FROM tokens WHERE name='head-parity' AND owner_id=?`, user.ID).Scan(&lastUsed); err != nil {
					t.Fatalf("read API token activity after GET %s: %v", target, err)
				}
				if lastUsed.Valid {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			var lastUsed sql.NullTime
			if err := srv.store.UsersDB.QueryRowContext(ctx, `SELECT last_used_at FROM tokens WHERE name='head-parity' AND owner_id=?`, user.ID).Scan(&lastUsed); err != nil || !lastUsed.Valid {
				t.Fatalf("API token activity was not recorded after GET %s: %v", target, err)
			}
		}
		beforeHead := serverDatabaseState(t, srv)
		head := httptest.NewRecorder()
		srv.router.ServeHTTP(head, makeUserRequest(http.MethodHead))
		afterHead := serverDatabaseState(t, srv)
		if changedTables := serverDatabaseStateChanges(beforeHead, afterHead); len(changedTables) > 0 {
			t.Errorf("HEAD %s changed persistent database tables: %s", target, strings.Join(changedTables, ", "))
		}
		if head.Code != get.Code {
			t.Errorf("HEAD %s status = %d; GET status = %d", target, head.Code, get.Code)
		}
		for _, name := range []string{"Content-Type", "Content-Length", "Cache-Control", "ETag", "Last-Modified", "Location", "Vary", "WWW-Authenticate"} {
			want := get.Header().Get(name)
			if name == "Content-Length" && want == "" && get.Body.Len() > 0 {
				want = strconv.Itoa(get.Body.Len())
			}
			if got := head.Header().Get(name); got != want {
				t.Errorf("HEAD %s %s = %q; GET = %q", target, name, got, want)
			}
		}
		if head.Body.Len() != 0 || len(head.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("HEAD %s returned %d body bytes and Set-Cookie %q", target, head.Body.Len(), head.Header().Values("Set-Cookie"))
		}
	}
}

func assertGETHeadParity(t *testing.T, srv *Server, routes, contract []routecontract.Route) {
	t.Helper()
	primaryHost := ""
	if len(srv.config.Server.Domains) > 0 {
		primaryHost = srv.config.Server.Domains[0]
	}
	seen := make(map[string]struct{})
	headers := []string{"Content-Type", "Content-Length", "Cache-Control", "ETag", "Last-Modified", "Location", "Content-Disposition", "Vary", "WWW-Authenticate"}
	for routeIndex, route := range routes {
		if route.Method != http.MethodGet || route.Prefix || isDeclaredWebSocketUpgrade(route, contract) {
			continue
		}
		path := regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(route.Path, "head-test")
		path = strings.TrimSuffix(path, "*")
		if path == "" {
			path = "/"
		}
		if _, exists := seen[path]; exists {
			continue
		}
		seen[path] = struct{}{}

		remoteAddr := "198.51." + strconv.Itoa(100+routeIndex/254) + "." + strconv.Itoa(routeIndex%254+1) + ":1234"
		getRequest := httptest.NewRequest(http.MethodGet, path, nil)
		getRequest.Host = primaryHost
		getRequest.RemoteAddr = remoteAddr
		beforeGet := serverDatabaseState(t, srv)
		getResponse := httptest.NewRecorder()
		srv.router.ServeHTTP(getResponse, getRequest)
		afterGet := serverDatabaseState(t, srv)
		// The AI.md contact GET row requires a new stored challenge; the conflict is logged in TODO.SERVER.md.
		contactChallengeGET := path == srv.config.Server.APIBasePath()+"/server/contact"
		if changedTables := serverDatabaseStateChanges(beforeGet, afterGet); len(changedTables) > 0 && !contactChallengeGET {
			t.Errorf("GET %s changed persistent database tables: %s", path, strings.Join(changedTables, ", "))
		}
		headRequest := httptest.NewRequest(http.MethodHead, path, nil)
		headRequest.Host = primaryHost
		headRequest.RemoteAddr = remoteAddr
		headResponse := httptest.NewRecorder()
		srv.router.ServeHTTP(headResponse, headRequest)
		afterHead := serverDatabaseState(t, srv)
		if changedTables := serverDatabaseStateChanges(afterGet, afterHead); len(changedTables) > 0 {
			t.Errorf("GET/HEAD %s changed persistent database tables: %s", path, strings.Join(changedTables, ", "))
		}
		if headResponse.Code != getResponse.Code {
			t.Errorf("HEAD %s status = %d; GET status = %d", path, headResponse.Code, getResponse.Code)
		}
		for _, name := range headers {
			// Contact responses include a newly generated CAPTCHA, so independent Content-Length values can differ.
			if name == "Content-Length" && path == srv.config.Server.APIBasePath()+"/server/contact" {
				continue
			}
			want := getResponse.Header().Get(name)
			if name == "Content-Length" && want == "" && getResponse.Body.Len() > 0 {
				want = strconv.Itoa(getResponse.Body.Len())
			}
			if got := headResponse.Header().Get(name); got != want {
				t.Errorf("HEAD %s %s = %q; GET = %q", path, name, got, want)
			}
		}
		if headResponse.Body.Len() != 0 {
			t.Errorf("HEAD %s returned %d body bytes", path, headResponse.Body.Len())
		}
		if cookies := headResponse.Header().Values("Set-Cookie"); len(cookies) != 0 {
			t.Errorf("HEAD %s set cookies: %q", path, cookies)
		}
	}
	consent := url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":` + strconv.FormatInt(time.Now().Unix(), 10) + `}`)
	for _, target := range []string{
		"/server/about?lang=fr",
		"/server/preferences/sync/import?theme=dark&lang=fr",
		srv.config.Server.APIBasePath() + "/server/preferences/sync/import?theme=dark&lang=fr",
	} {
		makeRequest := func(method string) *http.Request {
			request := httptest.NewRequest(method, target, nil)
			request.Host = primaryHost
			request.RemoteAddr = "198.51.100.252:1234"
			request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: consent})
			return request
		}
		get := httptest.NewRecorder()
		srv.router.ServeHTTP(get, makeRequest(http.MethodGet))
		beforeHead := serverDatabaseState(t, srv)
		head := httptest.NewRecorder()
		srv.router.ServeHTTP(head, makeRequest(http.MethodHead))
		after := serverDatabaseState(t, srv)
		if head.Code != get.Code {
			t.Errorf("HEAD %s status = %d; GET status = %d", target, head.Code, get.Code)
		}
		for _, name := range []string{"Content-Type", "Content-Length", "Cache-Control", "ETag", "Last-Modified", "Location", "Vary", "WWW-Authenticate"} {
			want := get.Header().Get(name)
			if name == "Content-Length" && want == "" && get.Body.Len() > 0 {
				want = strconv.Itoa(get.Body.Len())
			}
			if got := head.Header().Get(name); got != want {
				t.Errorf("HEAD %s %s = %q; GET = %q", target, name, got, want)
			}
		}
		if head.Body.Len() != 0 || len(head.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("HEAD %s returned %d body bytes and Set-Cookie %q; want no body or cookie changes", target, head.Body.Len(), head.Header().Values("Set-Cookie"))
		}
		if changedTables := serverDatabaseStateChanges(beforeHead, after); len(changedTables) > 0 {
			t.Errorf("HEAD %s changed persistent database tables: %s", target, strings.Join(changedTables, ", "))
		}
		if target == "/server/about?lang=fr" && !hasResponseCookie(get, "lang") {
			t.Error("GET ?lang=fr with preference consent did not set the language cookie")
		}
		if strings.Contains(target, "/preferences/sync/import?") && (!hasResponseCookie(get, "theme") || !hasResponseCookie(get, "lang")) {
			t.Errorf("GET %s did not set imported preference cookies", target)
		}
	}
}

func hasResponseCookie(response *httptest.ResponseRecorder, name string) bool {
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == name {
			return true
		}
	}
	return false
}

func serverDatabaseState(t *testing.T, srv *Server) string {
	t.Helper()
	var state strings.Builder
	for _, database := range []struct {
		name string
		db   interface {
			QueryContext(context.Context, string, ...any) (*sql.Rows, error)
			QueryRowContext(context.Context, string, ...any) *sql.Row
		}
	}{{name: "server", db: srv.store.ServerDB}, {name: "users", db: srv.store.UsersDB}} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		rows, err := database.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
		if err != nil {
			cancel()
			t.Fatalf("list %s database tables: %v", database.name, err)
		}
		for rows.Next() {
			var table string
			if err := rows.Scan(&table); err != nil {
				if closeErr := rows.Close(); closeErr != nil {
					t.Errorf("close %s database table list after scan error: %v", database.name, closeErr)
				}
				cancel()
				t.Fatalf("scan %s database table: %v", database.name, err)
			}
			// HEAD may update security rate accounting, which AI.md explicitly permits.
			if database.name == "server" && table == "rate_limits" {
				continue
			}
			quoted := `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
			columnRows, err := database.db.QueryContext(ctx, `PRAGMA table_info(`+quoted+`)`)
			if err != nil {
				if closeErr := rows.Close(); closeErr != nil {
					t.Errorf("close %s database table list after count error: %v", database.name, closeErr)
				}
				cancel()
				t.Fatalf("inspect %s database table %q: %v", database.name, table, err)
			}
			var columns []string
			for columnRows.Next() {
				var cid int
				var column, dataType string
				var notNull, primaryKey int
				var defaultValue any
				if err := columnRows.Scan(&cid, &column, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
					_ = columnRows.Close()
					_ = rows.Close()
					cancel()
					t.Fatalf("read %s database table %q columns: %v", database.name, table, err)
				}
				columns = append(columns, `"`+strings.ReplaceAll(column, `"`, `""`)+`"`)
			}
			if err := columnRows.Err(); err != nil {
				_ = columnRows.Close()
				_ = rows.Close()
				cancel()
				t.Fatalf("iterate %s database table %q columns: %v", database.name, table, err)
			}
			if err := columnRows.Close(); err != nil {
				_ = rows.Close()
				cancel()
				t.Fatalf("close %s database table %q columns: %v", database.name, table, err)
			}
			if len(columns) == 0 {
				continue
			}
			query := `SELECT * FROM ` + quoted + ` ORDER BY ` + strings.Join(columns, `, `)
			dataRows, err := database.db.QueryContext(ctx, query)
			if err != nil {
				_ = rows.Close()
				cancel()
				t.Fatalf("read %s database table %q rows: %v", database.name, table, err)
			}
			values := make([]any, len(columns))
			pointers := make([]any, len(values))
			for i := range values {
				pointers[i] = &values[i]
			}
			tableKey := database.name + "/" + table
			encodedColumns, err := json.Marshal(columns)
			if err != nil {
				_ = rows.Close()
				cancel()
				t.Fatalf("encode %s database table %q columns: %v", database.name, table, err)
			}
			state.WriteString(tableKey)
			state.WriteString(":schema=")
			state.Write(encodedColumns)
			state.WriteByte('\n')
			for dataRows.Next() {
				if err := dataRows.Scan(pointers...); err != nil {
					_ = dataRows.Close()
					_ = rows.Close()
					cancel()
					t.Fatalf("scan %s database table %q row: %v", database.name, table, err)
				}
				encoded, err := json.Marshal(values)
				if err != nil {
					_ = dataRows.Close()
					_ = rows.Close()
					cancel()
					t.Fatalf("encode %s database table %q row: %v", database.name, table, err)
				}
				state.WriteString(tableKey)
				state.WriteByte(':')
				state.Write(encoded)
				state.WriteByte('\n')
			}
			if err := dataRows.Err(); err != nil {
				_ = dataRows.Close()
				_ = rows.Close()
				cancel()
				t.Fatalf("iterate %s database table %q rows: %v", database.name, table, err)
			}
			if err := dataRows.Close(); err != nil {
				_ = rows.Close()
				cancel()
				t.Fatalf("close %s database table %q rows: %v", database.name, table, err)
			}
		}
		if err := rows.Err(); err != nil {
			if closeErr := rows.Close(); closeErr != nil {
				t.Errorf("close %s database table list after iteration error: %v", database.name, closeErr)
			}
			t.Fatalf("iterate %s database tables: %v", database.name, err)
		}
		if err := rows.Close(); err != nil {
			cancel()
			t.Fatalf("close %s database table list: %v", database.name, err)
		}
		cancel()
	}
	return state.String()
}

func serverDatabaseStateChanges(before, after string) []string {
	collect := func(state string) map[string][]string {
		result := make(map[string][]string)
		for _, line := range strings.Split(state, "\n") {
			separator := strings.IndexByte(line, ':')
			if separator < 0 {
				continue
			}
			key := line[:separator]
			result[key] = append(result[key], line)
		}
		return result
	}
	left, right := collect(before), collect(after)
	keys := make(map[string]struct{}, len(left)+len(right))
	for key := range left {
		keys[key] = struct{}{}
	}
	for key := range right {
		keys[key] = struct{}{}
	}
	changed := make([]string, 0)
	for key := range keys {
		if strings.Join(left[key], "\n") != strings.Join(right[key], "\n") {
			changed = append(changed, key)
		}
	}
	sort.Strings(changed)
	return changed
}

func assertRoutePrefixesCovered(t *testing.T, contract, registered []routecontract.Route) {
	t.Helper()
	contractKeys := routeContractKeys(routecontract.ExpandGETRoutesWithHEAD(contract))
	for _, prefix := range contract {
		if !prefix.Prefix {
			continue
		}
		base := strings.TrimSuffix(prefix.Path, "*")
		root := strings.TrimSuffix(base, "/")
		found := false
		for _, mounted := range registered {
			if mounted.Prefix || mounted.Path != root && !strings.HasPrefix(mounted.Path, base) {
				continue
			}
			if isDeclaredWebSocketUpgradeHead(mounted, contract) {
				continue
			}
			found = true
			declaredRoute := mounted
			if mounted.Method == http.MethodHead {
				declaredRoute.Method = http.MethodGet
			}
			if _, declared := contractKeys[routeContractKey(mounted.Method, mounted.Path)]; !declared && !hasEquivalentRoute(declaredRoute, contract) {
				t.Errorf("%s is registered under prefix %s but missing from AI.md or IDEA.md", routeContractKey(mounted.Method, mounted.Path), prefix.Path)
			}
		}
		if !found {
			t.Errorf("prefix %s is declared but has no registered routes", prefix.Path)
		}
	}
}

func isDeclaredWebSocketUpgradeHead(route routecontract.Route, contract []routecontract.Route) bool {
	return route.Method == http.MethodHead && isDeclaredWebSocketUpgrade(route, contract)
}

func isDeclaredWebSocketUpgrade(route routecontract.Route, contract []routecontract.Route) bool {
	if route.Method != http.MethodGet && route.Method != http.MethodHead {
		return false
	}
	for _, declared := range contract {
		if declared.Method == http.MethodGet && declared.WebSocketUpgrade && (routecontract.RoutePathMatches(declared.Path, route.Path) || routecontract.RoutePathMatches(route.Path, declared.Path)) {
			return true
		}
	}
	return false
}

func hasEquivalentRoute(route routecontract.Route, candidates []routecontract.Route) bool {
	for _, candidate := range candidates {
		if strings.EqualFold(route.Method, candidate.Method) && (routecontract.RoutePathMatches(candidate.Path, route.Path) || routecontract.RoutePathMatches(route.Path, candidate.Path)) {
			return true
		}
	}
	return false
}

func TestExternalAuthRouteConditionsFollowEnabledProviderFamilies(t *testing.T) {
	cfg := config.DefaultConfig()
	conditions := externalAuthRouteConditions(cfg)
	for _, condition := range []string{
		"OIDC provider {provider} enabled",
		"LDAP provider {provider} enabled",
		"at least one LDAP provider enabled",
		"SAML provider {provider} enabled",
		"at least one SAML provider enabled",
		"any OIDC, LDAP, or SAML provider enabled",
	} {
		if conditions[condition] {
			t.Errorf("condition %q = true with no configured providers", condition)
		}
	}

	cfg.Server.Auth.OIDC.Enabled = true
	cfg.Server.Auth.OIDC.Providers = []config.OIDCProvider{{Name: "work"}}
	conditions = externalAuthRouteConditions(cfg)
	if !conditions["OIDC provider {provider} enabled"] || !conditions["any OIDC, LDAP, or SAML provider enabled"] {
		t.Fatalf("enabled OIDC provider did not enable its route conditions: %v", conditions)
	}
	if conditions["at least one LDAP provider enabled"] || conditions["at least one SAML provider enabled"] {
		t.Fatalf("OIDC-only configuration enabled another provider family: %v", conditions)
	}
}

func configConditionEnabled(cfg *config.ServerConfig, condition string) (bool, bool) {
	if condition == "debug" {
		return cfg.CLI.Debug, true
	}
	if enabled, ok := externalAuthRouteConditions(cfg)[condition]; ok {
		return enabled, true
	}
	value := reflect.ValueOf(cfg)
	parts := strings.Split(condition, ".")
	if len(parts) > 2 && strings.Join(parts[:2], ".") == "server.features" {
		value = reflect.ValueOf(cfg.Server.Features)
		parts = parts[2:]
	}
	for _, part := range parts {
		for value.Kind() == reflect.Pointer {
			if value.IsNil() {
				return false, false
			}
			value = value.Elem()
		}
		if value.Kind() != reflect.Struct {
			return false, false
		}
		found := false
		for index := 0; index < value.NumField(); index++ {
			field := value.Type().Field(index)
			tag := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if tag == part {
				value = value.Field(index)
				found = true
				break
			}
		}
		if !found {
			return false, false
		}
	}
	for value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return false, false
		}
		value = value.Elem()
	}
	if value.Kind() != reflect.Bool {
		return false, false
	}
	return value.Bool(), true
}

func ideaCapabilityEnabled(idea, capability string) bool {
	if capability == "organization_billing" {
		apiRoutes, err := routecontract.ParseIDEA(idea, routecontract.Options{APIVersion: "v1", AdminPath: "administration"})
		if err != nil {
			return false
		}
		for _, route := range apiRoutes {
			if strings.HasPrefix(route.Path, "/api/") && strings.Contains(route.Path, "/orgs/{slug}/billing") {
				return true
			}
		}
		return false
	}
	pattern := regexp.MustCompile(`(?m)(?:^|[^a-zA-Z0-9_])` + regexp.QuoteMeta(capability) + `(?:$|[^a-zA-Z0-9_])`)
	return pattern.MatchString(idea)
}

func routeContractKeys(routes []routecontract.Route) map[string]struct{} {
	keys := make(map[string]struct{}, len(routes))
	for _, route := range routes {
		keys[routeContractKey(route.Method, route.Path)] = struct{}{}
	}
	return keys
}

func routeContractKey(method, path string) string {
	path = regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(path, "{}")
	return strings.ToUpper(method) + " " + path
}

func TestRouteContractKeysDoNotTreatDynamicRoutesAsStaticRoutes(t *testing.T) {
	keys := routeContractKeys([]routecontract.Route{{Method: http.MethodGet, Path: "/api/v1/users/{username}"}})
	if _, exists := keys[routeContractKey(http.MethodGet, "/api/v1/users/consents")]; exists {
		t.Fatal("dynamic user route must not satisfy the static consents route")
	}
}

func TestAIResponseContractsReachOpenAPIFromRegisteredRoutes(t *testing.T) {
	const apiBasePath = "/api/v1"
	const adminPath = "admin"
	registry := routecontract.NewRegistry(routecontract.Options{APIVersion: "v1", AdminPath: adminPath}, nil)
	router := routecontract.WrapRouter(chi.NewRouter(), registry)
	for _, path := range []string{
		"/api/autodiscover", apiBasePath, "/api/healthz",
		apiBasePath + "/server/healthz", apiBasePath + "/server/healthz.txt",
		apiBasePath + "/server/" + adminPath + "/setup",
		apiBasePath + "/server/" + adminPath + "/nodes",
		apiBasePath + "/server/" + adminPath + "/nodes/{node}",
		apiBasePath + "/server/" + adminPath + "/nodes/settings",
		apiBasePath + "/server/" + adminPath + "/moderation/orgs",
		apiBasePath + "/server/" + adminPath + "/moderation/orgs/{slug}",
		apiBasePath + "/server/" + adminPath + "/moderation/orgs/invites",
		apiBasePath + "/server/" + adminPath + "/admins/invites",
		apiBasePath + "/server/" + adminPath + "/users/invites",
		apiBasePath + "/server/" + adminPath + "/users/invites/{id}",
		apiBasePath + "/server/auth/invite/user/{token}",
	} {
		router.Get(path, func(http.ResponseWriter, *http.Request) {})
	}
	router.Post(apiBasePath+"/server/"+adminPath+"/admins/{username}/disable", func(http.ResponseWriter, *http.Request) {})
	router.Post(apiBasePath+"/server/"+adminPath+"/admins/{username}/enable", func(http.ResponseWriter, *http.Request) {})
	router.Post(apiBasePath+"/server/"+adminPath+"/moderation/users/{id}/disable", func(http.ResponseWriter, *http.Request) {})
	router.Post(apiBasePath+"/server/"+adminPath+"/moderation/users/{id}/enable", func(http.ResponseWriter, *http.Request) {})
	router.Post(apiBasePath+"/server/"+adminPath+"/security/blocked-ips/bulk", func(http.ResponseWriter, *http.Request) {})
	router.Post(apiBasePath+"/server/"+adminPath+"/nodes/tokens", func(http.ResponseWriter, *http.Request) {})
	router.Post(apiBasePath+"/server/"+adminPath+"/nodes/leave", func(http.ResponseWriter, *http.Request) {})
	router.Post(apiBasePath+"/server/"+adminPath+"/moderation/orgs", func(http.ResponseWriter, *http.Request) {})
	router.Post(apiBasePath+"/server/"+adminPath+"/moderation/orgs/{slug}/disable", func(http.ResponseWriter, *http.Request) {})
	router.Post(apiBasePath+"/server/"+adminPath+"/moderation/orgs/{slug}/enable", func(http.ResponseWriter, *http.Request) {})
	router.Delete(apiBasePath+"/server/"+adminPath+"/moderation/orgs/{slug}", func(http.ResponseWriter, *http.Request) {})
	router.Post(apiBasePath+"/server/"+adminPath+"/moderation/orgs/invites", func(http.ResponseWriter, *http.Request) {})
	router.Delete(apiBasePath+"/server/"+adminPath+"/moderation/orgs/invites/{invite_id}", func(http.ResponseWriter, *http.Request) {})
	router.Post(apiBasePath+"/server/"+adminPath+"/admins/invite", func(http.ResponseWriter, *http.Request) {})
	router.Delete(apiBasePath+"/server/"+adminPath+"/admins/invites/{id}", func(http.ResponseWriter, *http.Request) {})
	router.Post(apiBasePath+"/server/"+adminPath+"/users/invites", func(http.ResponseWriter, *http.Request) {})
	router.Delete(apiBasePath+"/server/"+adminPath+"/users/invites/{id}", func(http.ResponseWriter, *http.Request) {})
	router.Get(apiBasePath+"/server/auth/invite/server/{token}", func(http.ResponseWriter, *http.Request) {})
	router.Post(apiBasePath+"/server/auth/invite/server/{token}", func(http.ResponseWriter, *http.Request) {})
	router.Post(apiBasePath+"/server/auth/invite/user/{token}", func(http.ResponseWriter, *http.Request) {})
	if err := registerAIResponseContracts(registry, apiBasePath, adminPath, true, "invite"); err != nil {
		t.Fatalf("register AI response contracts: %v", err)
	}

	operations := appswagger.OpenAPIOperations(router, apiBasePath, adminPath)
	spec := map[string]interface{}{"paths": map[string]interface{}{}}
	appswagger.AddOperations(spec, operations)
	paths := spec["paths"].(map[string]interface{})
	for _, route := range registry.AllRoutes() {
		if route.Class == routecontract.API && route.Method != http.MethodHead && route.Response == nil {
			t.Errorf("registered %s %s has no AI response contract", route.Method, route.Path)
		}
	}
	for _, check := range []struct {
		path           string
		method         string
		status         int
		properties     []string
		dataProperties []string
		itemProperties []string
	}{
		{path: "/api/autodiscover", method: "get", status: http.StatusOK, dataProperties: []string{"name", "version", "api", "urls", "cli_versions", "cli_min_version"}},
		{path: "/api/v1", method: "get", status: http.StatusOK, dataProperties: []string{"name", "version", "api", "urls", "cli_versions", "cli_min_version"}},
		{path: "/api/healthz", method: "get", status: http.StatusOK, properties: []string{"project", "status", "version", "checks"}},
		{path: "/server/healthz", method: "get", status: http.StatusOK, properties: []string{"project", "status", "version", "checks"}},
		{path: "/server/healthz.txt", method: "get", status: http.StatusOK, properties: []string{"project", "status", "version", "checks"}},
		{path: "/server/auth/invite/server/{token}", method: "get", status: http.StatusOK, properties: []string{"valid", "expires_at"}},
		{path: "/server/auth/invite/server/{token}", method: "post", status: http.StatusCreated, properties: []string{"admin", "status"}},
	} {
		pathItem, ok := paths[check.path].(map[string]interface{})
		if !ok {
			t.Fatalf("OpenAPI path %q missing", check.path)
		}
		operation, ok := pathItem[check.method].(map[string]interface{})
		if !ok {
			t.Fatalf("OpenAPI %s %q missing", strings.ToUpper(check.method), check.path)
		}
		responses, ok := operation["responses"].(map[string]interface{})
		if !ok {
			t.Fatalf("OpenAPI %s %q has no response contract", strings.ToUpper(check.method), check.path)
		}
		response, ok := responses[strconv.Itoa(check.status)].(map[string]interface{})
		if !ok {
			t.Fatalf("OpenAPI %s %q missing status %d response: %#v", strings.ToUpper(check.method), check.path, check.status, responses)
		}
		content := response["content"].(map[string]interface{})
		media := content["application/json"].(map[string]interface{})
		schema := media["schema"].(map[string]interface{})
		properties, _ := schema["properties"].(map[string]interface{})
		if len(check.dataProperties) > 0 {
			data, ok := properties["data"].(map[string]interface{})
			if !ok {
				t.Fatalf("OpenAPI response %q has no data object: %#v", check.path, schema)
			}
			properties, _ = data["properties"].(map[string]interface{})
			for _, property := range check.dataProperties {
				if _, ok := properties[property]; !ok {
					t.Errorf("OpenAPI response %q data missing property %q: %#v", check.path, property, properties)
				}
			}
		}
		if len(check.itemProperties) > 0 {
			items, ok := schema["items"].(map[string]interface{})
			if !ok {
				items, ok = properties["items"].(map[string]interface{})
				if !ok {
					t.Fatalf("OpenAPI response %q has no items array schema: %#v", check.path, schema)
				}
			}
			properties, _ = items["properties"].(map[string]interface{})
			for _, property := range check.itemProperties {
				if _, ok := properties[property]; !ok {
					t.Errorf("OpenAPI response %q items missing property %q: %#v", check.path, property, properties)
				}
			}
		}
		for _, property := range check.properties {
			if _, ok := properties[property]; !ok {
				t.Errorf("OpenAPI response %q missing property %q: %#v", check.path, property, properties)
			}
		}
	}
}

func isConformancePage(path string) bool {
	switch path {
	case "/", "/server/about", "/server/help", "/server/contact", "/server/dpo", "/server/federation", "/server/privacy", "/server/terms", "/server/security", "/server/security/policy", "/server/security/thanks", "/server/help/mcp", "/server/preferences", "/server/preferences/sync", "/server/auth/login", "/server/auth/register", "/server/auth/password/forgot", "/server/auth/username/forgot", "/server/auth/password/reset/test-token", "/server/auth/activate/test-token", "/server/auth/verify/test-token", "/server/auth/invite/server/test-token", "/server/auth/invite/user/test-token", "/server/auth/2fa", "/server/docs/swagger", "/server/docs/graphql":
		return true
	default:
		return false
	}
}

func assertPublicPageConformance(t *testing.T, router chi.Routes, path, body string) {
	t.Helper()
	doc, err := xhtml.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse rendered page: %v", err)
	}
	labelFor := map[string]bool{}
	counts := map[string]int{}
	pageHeaderCount := 0
	pageLeadCount := 0
	publicHeaderCount := 0
	publicFooterCount := 0
	breadcrumbCount := 0
	breadcrumbTarget := ""
	breadcrumbLabel := ""
	containerCount := 0
	sectionCardCount := 0
	focusables := make([]*xhtml.Node, 0, 8)
	type control struct {
		id, accessibleName string
		wrapped            bool
	}
	controls := make([]control, 0)
	var walk func(*xhtml.Node, bool, bool, bool, bool, bool, bool)
	walk = func(node *xhtml.Node, inTableWrapper, inLabel, hiddenAncestor, inMain, inSectionCard, inPageHeader bool) {
		if node.Type == xhtml.ElementNode {
			attrs := make(map[string]string, len(node.Attr))
			for _, attr := range node.Attr {
				attrs[strings.ToLower(attr.Key)] = attr.Val
				if strings.EqualFold(attr.Key, "style") {
					t.Errorf("rendered page contains inline style on <%s>", node.Data)
				}
				if strings.HasPrefix(strings.ToLower(attr.Key), "on") {
					t.Errorf("rendered page contains inline event handler %q", attr.Key)
				}
			}
			if node.Data == "label" && attrs["for"] != "" {
				labelFor[attrs["for"]] = true
			}
			if classContains(node, "section-card") {
				if node.Data != "section" && node.Data != "article" {
					t.Error("rendered .section-card must use a semantic <section> or <article> element")
				} else {
					sectionCardCount++
					if inSectionCard {
						t.Error("rendered page contains a .section-card inside another .section-card")
					}
					heading := firstElement(node, "h2")
					if heading == nil {
						t.Error("rendered .section-card has no h2 heading")
					} else {
						headingID := attributeValue(heading, "id")
						if headingID == "" || attrs["aria-labelledby"] != headingID {
							t.Error("rendered .section-card must be labelled by its h2 id")
						}
					}
					if elementCount(node, "h2") != 1 {
						t.Error("rendered .section-card must have exactly one h2 heading")
					}
					inSectionCard = true
				}
			}
			switch node.Data {
			case "main":
				counts[node.Data]++
				if attrs["id"] != "main-content" || !classContains(node, "site-main") {
					t.Error("rendered page main landmark must be #main-content.site-main")
				}
				inMain = true
			case "h1":
				counts[node.Data]++
				if !classContains(node, "page-title") {
					t.Error("rendered page h1 must use .page-title")
				}
				if !inPageHeader {
					t.Error("rendered page title must be inside .page-header")
				}
			case "h2":
				if inMain && !inSectionCard && path != "/" {
					t.Error("rendered public page h2 must belong to a .section-card")
				}
			case "style":
				t.Error("rendered page contains a <style> element")
			case "img":
				if _, ok := attrs["alt"]; !ok {
					t.Error("rendered page contains an image without alt")
				}
			case "table":
				if !hasElement(node, "thead") {
					t.Error("rendered table has no <thead>")
				}
				if !inTableWrapper {
					t.Error("rendered table is not inside .table-wrapper")
				}
			case "script":
				if attrs["type"] != "application/ld+json" && strings.TrimSpace(textContent(node)) != "" {
					t.Error("rendered page contains an executable script body")
				}
			case "a":
				if href := attrs["href"]; href != "" {
					if parsed, parseErr := url.Parse(href); parseErr == nil && !parsed.IsAbs() && !strings.HasPrefix(href, "//") && parsed.Path != "" {
						ctx := chi.NewRouteContext()
						if !router.Match(ctx, http.MethodGet, parsed.Path) {
							t.Errorf("internal link %q has no registered GET route", href)
						}
					}
				}
			}
			if classContains(node, "page-header") {
				pageHeaderCount++
				inPageHeader = true
			}
			if classContains(node, "page-lead") {
				pageLeadCount++
				if !inPageHeader {
					t.Error("rendered .page-lead must be inside .page-header")
				}
			}
			if node.Data == "header" && classContains(node, "site-header") {
				publicHeaderCount++
			}
			if node.Data == "footer" && classContains(node, "site-footer") {
				publicFooterCount++
			}
			if classContains(node, "breadcrumb") {
				breadcrumbCount++
				breadcrumbLabel = attrs["aria-label"]
				if link := firstElement(node, "a"); link != nil {
					breadcrumbTarget = attributeValue(link, "href")
				}
			}
			if inMain && classContains(node, "container") {
				containerCount++
				widthModifiers := 0
				for _, width := range []string{"container-sm", "container-md", "container-lg"} {
					if classContains(node, width) {
						widthModifiers++
					}
				}
				if widthModifiers != 1 {
					t.Errorf("rendered .container has %d width modifiers, want exactly one", widthModifiers)
				}
			}
			_, hiddenAttribute := attrs["hidden"]
			_, dialogOpen := attrs["open"]
			hidden := hiddenAncestor || hiddenAttribute || attrs["aria-hidden"] == "true" || node.Data == "dialog" && !dialogOpen
			if node.Data == "a" && attrs["href"] != "" || node.Data == "button" || node.Data == "input" || node.Data == "select" || node.Data == "textarea" || attrs["tabindex"] == "0" {
				if !hidden && attrs["type"] != "hidden" {
					focusables = append(focusables, node)
				}
			}
			if node.Data == "form" && strings.EqualFold(attrs["method"], "post") && !hasInput(node, "csrf_token") {
				t.Error("POST form does not carry the required csrf_token field")
			}
			if node.Data == "input" && attrs["type"] != "hidden" && attrs["type"] != "submit" && attrs["type"] != "button" && attrs["type"] != "reset" || node.Data == "select" || node.Data == "textarea" {
				controls = append(controls, control{id: attrs["id"], accessibleName: attrs["aria-label"], wrapped: inLabel})
			}
			if node.Data == "button" {
				controls = append(controls, control{accessibleName: attrs["aria-label"], wrapped: strings.TrimSpace(textContent(node)) != ""})
			}
			inTableWrapper = inTableWrapper || node.Data == "div" && strings.Contains(" "+attrs["class"]+" ", " table-wrapper ")
			inLabel = inLabel || node.Data == "label"
			if node.Data == "form" {
				inLabel = false
			}
			hiddenAncestor = hidden
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child, inTableWrapper, inLabel, hiddenAncestor, inMain, inSectionCard, inPageHeader)
		}
	}
	walk(doc, false, false, false, false, false, false)
	for _, tag := range []string{"main", "h1"} {
		if counts[tag] != 1 {
			t.Errorf("rendered page has %d <%s> elements, want 1", counts[tag], tag)
		}
	}
	if pageHeaderCount != 1 {
		t.Errorf("rendered page has %d .page-header elements, want 1", pageHeaderCount)
	}
	if pageLeadCount != 1 {
		t.Errorf("rendered page has %d .page-lead elements, want 1", pageLeadCount)
	}
	if publicHeaderCount != 1 || publicFooterCount != 1 {
		t.Errorf("rendered page has %d public headers and %d public footers, want one of each", publicHeaderCount, publicFooterCount)
	}
	wantBreadcrumb := ""
	if strings.HasPrefix(path, "/server/help/") {
		wantBreadcrumb = "/server/help"
	} else if strings.HasPrefix(path, "/server/preferences/") {
		wantBreadcrumb = "/server/preferences"
	}
	if wantBreadcrumb == "" && breadcrumbCount != 0 {
		t.Errorf("rendered hub page has %d breadcrumbs, want none", breadcrumbCount)
	} else if wantBreadcrumb != "" && (breadcrumbCount != 1 || breadcrumbTarget != wantBreadcrumb || breadcrumbLabel == "") {
		t.Errorf("rendered sub-page breadcrumb count/target/label = %d/%q/%q, want 1/%q/non-empty", breadcrumbCount, breadcrumbTarget, breadcrumbLabel, wantBreadcrumb)
	}
	if containerCount != 1 {
		t.Errorf("rendered page has %d .container elements, want 1", containerCount)
	}
	if sectionCardCount == 0 && path != "/" {
		t.Error("rendered public page has no .section-card")
	}
	for _, item := range controls {
		if item.accessibleName == "" && !item.wrapped && (item.id == "" || !labelFor[item.id]) {
			t.Error("rendered form control has no associated label")
		}
	}
	if len(focusables) < 2 || classContains(focusables[0], "skip-link") == false || classContains(focusables[1], "skip-link") == false {
		first := make([]string, 0, 4)
		for _, node := range focusables[:min(len(focusables), 4)] {
			first = append(first, "<"+node.Data+">")
			for _, attr := range node.Attr {
				if attr.Key == "href" || attr.Key == "class" || attr.Key == "id" {
					first = append(first, attr.Key+"="+attr.Val)
				}
			}
		}
		t.Errorf("the first two focusable elements are not skip links; first focusable attributes: %v", first)
	}
}

func hasElement(parent *xhtml.Node, name string) bool {
	for child := parent.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == xhtml.ElementNode && child.Data == name || hasElement(child, name) {
			return true
		}
	}
	return false
}

func firstElement(parent *xhtml.Node, name string) *xhtml.Node {
	for child := parent.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == xhtml.ElementNode && child.Data == name {
			return child
		}
		if found := firstElement(child, name); found != nil {
			return found
		}
	}
	return nil
}

func elementCount(parent *xhtml.Node, name string) int {
	count := 0
	if parent.Type == xhtml.ElementNode && parent.Data == name {
		count++
	}
	for child := parent.FirstChild; child != nil; child = child.NextSibling {
		count += elementCount(child, name)
	}
	return count
}

func attributeValue(node *xhtml.Node, name string) string {
	for _, attr := range node.Attr {
		if strings.EqualFold(attr.Key, name) {
			return attr.Val
		}
	}
	return ""
}

func hasInput(parent *xhtml.Node, name string) bool {
	for child := parent.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == xhtml.ElementNode && child.Data == "input" {
			for _, attr := range child.Attr {
				if attr.Key == "name" && attr.Val == name {
					return true
				}
			}
		}
		if hasInput(child, name) {
			return true
		}
	}
	return false
}

func textContent(node *xhtml.Node) string {
	if node.Type == xhtml.TextNode {
		return node.Data
	}
	var text strings.Builder
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		text.WriteString(textContent(child))
	}
	return text.String()
}

func classContains(node *xhtml.Node, class string) bool {
	for _, attr := range node.Attr {
		if attr.Key == "class" && strings.Contains(" "+attr.Val+" ", " "+class+" ") {
			return true
		}
	}
	return false
}

// TestIsPortAvailable verifies a port with an active listener reports
// unavailable, and reports available again once the listener closes.
func TestIsPortAvailable(t *testing.T) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("failed to acquire an ephemeral port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port

	if isPortAvailable(port) {
		t.Errorf("expected port %d to be unavailable while listener is open", port)
	}

	if err := ln.Close(); err != nil {
		t.Fatalf("close test listener: %v", err)
	}

	if !isPortAvailable(port) {
		t.Errorf("expected port %d to be available after listener closed", port)
	}
}

// TestSelectRandomPort verifies the returned port is either 0 (range exhausted)
// or within the documented 64000-64999 range, and is actually
// available at the moment it's returned.
func TestSelectRandomPort(t *testing.T) {
	got := selectRandomPort()
	if got == 0 {
		return
	}
	if got < 64000 || got >= 65000 {
		t.Errorf("selectRandomPort() = %d, want 0 or in [64000,65000)", got)
	}
	if !isPortAvailable(got) {
		t.Errorf("selectRandomPort() returned %d which is not available", got)
	}
}

// TestServerBaseURL covers the scheme/host resolution precedence: TLS
// presence, X-Forwarded-Proto, and X-Forwarded-Host.
func TestServerBaseURL(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"caslink.casapps.us", "api.caslink.casapps.us"}
	s := newTestServer(t, cfg)

	tests := []struct {
		name  string
		setup func(r *http.Request)
		host  string
		want  string
	}{
		{
			name:  "plain http, no forwarding",
			setup: func(r *http.Request) {},
			host:  "caslink.casapps.us",
			want:  "http://caslink.casapps.us",
		},
		{
			name: "forwarded proto https",
			setup: func(r *http.Request) {
				r.Header.Set("X-Forwarded-Proto", "https")
			},
			host: "caslink.casapps.us",
			want: "https://caslink.casapps.us",
		},
		{
			name: "forwarded host overrides Host",
			setup: func(r *http.Request) {
				r.Header.Set("X-Forwarded-Host", "public.caslink.casapps.us")
			},
			host: "internal.caslink.casapps.us",
			want: "http://public.caslink.casapps.us",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Host = tt.host
			tt.setup(r)
			if strings.HasPrefix(tt.name, "forwarded") {
				r = r.WithContext(config.WithTrustedProxy(r.Context(), true))
			}
			if got := s.baseURL(r); got != tt.want {
				t.Errorf("baseURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestServerBaseURLIncludesConfiguredPrefix(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"caslink.casapps.us"}
	s := newTestServer(t, cfg)
	s.config.Server.BaseURL = "/myproject/"
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Host = "caslink.casapps.us"
	if got, want := s.baseURL(r), "http://caslink.casapps.us/myproject"; got != want {
		t.Fatalf("baseURL() = %q, want %q", got, want)
	}
}

// TestServerRobotsTxtDefaultAdminPath verifies the default "administration" segment
// is disallowed when Server.AdminPath is unset.
func TestServerRobotsTxtDefaultAdminPath(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Domains = []string{"caslink.casapps.us"}
	s := newTestServer(t, cfg)

	r := httptest.NewRequest(http.MethodGet, "http://caslink.casapps.us/robots.txt", nil)
	w := httptest.NewRecorder()
	s.robotsTxt(w, r)

	body := w.Body.String()
	if !strings.Contains(body, "Disallow: /server/administration") {
		t.Errorf("expected default admin path disallowed, body=%q", body)
	}
	if !strings.Contains(body, "Sitemap: http://caslink.casapps.us/sitemap.xml") {
		t.Errorf("expected sitemap reference, body=%q", body)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want text/plain prefix", ct)
	}
}

// TestServerRobotsTxtCustomAdminPath verifies a configured admin path is
// reflected in the Disallow line instead of the default.
func TestServerRobotsTxtCustomAdminPath(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.AdminPath = "secret-panel"
	s := newTestServer(t, cfg)

	r := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	r.Host = "caslink.test"
	w := httptest.NewRecorder()
	s.robotsTxt(w, r)

	body := w.Body.String()
	if !strings.Contains(body, "Disallow: /server/secret-panel") {
		t.Errorf("expected custom admin path disallowed, body=%q", body)
	}
	if strings.Contains(body, "/server/administration") {
		t.Errorf("did not expect default admin path in body=%q", body)
	}
}

func TestServerRobotsTxtUsesAdminOverrides(t *testing.T) {
	cfg := &config.ServerConfig{}
	s := newTestServer(t, cfg)
	if err := s.store.SetConfigValue("web.robots.allow", `["/public"]`, "test"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetConfigValue("web.robots.deny", `["/private"]`, "test"); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.robotsTxt(w, httptest.NewRequest(http.MethodGet, "http://caslink.test/robots.txt", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Allow: /public") || !strings.Contains(w.Body.String(), "Disallow: /private") {
		t.Fatalf("robots.txt status/body = %d %q", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "Allow: /api") {
		t.Fatalf("robots.txt retained the default allow list: %q", w.Body.String())
	}
}

// TestServerSitemapXML verifies the sitemap is well-formed XML rooted at
// the resolved base URL, and includes the expected static pages.
func TestServerSitemapXML(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Domains = []string{"caslink.casapps.us"}
	s := newTestServer(t, cfg)

	r := httptest.NewRequest(http.MethodGet, "http://caslink.casapps.us/sitemap.xml", nil)
	w := httptest.NewRecorder()
	s.sitemapXML(w, r)

	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/xml") {
		t.Errorf("Content-Type = %q, want application/xml prefix", ct)
	}
	body := w.Body.String()
	for _, want := range []string{
		"<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
		"<loc>http://caslink.casapps.us/</loc>",
		"<loc>http://caslink.casapps.us/server/about</loc>",
		"<loc>http://caslink.casapps.us/server/help</loc>",
		"<loc>http://caslink.casapps.us/server/privacy</loc>",
		"<loc>http://caslink.casapps.us/server/terms</loc>",
		"<loc>http://caslink.casapps.us/server/docs/swagger</loc>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("sitemap missing %q, body=%q", want, body)
		}
	}
}

func TestServerSitemapHonorsRobotsRules(t *testing.T) {
	s := newTestServer(t, &config.ServerConfig{})
	if err := s.store.SetConfigValue("web.robots.allow", `["/server"]`, "test"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetConfigValue("web.robots.deny", `["/server/help"]`, "test"); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.sitemapXML(w, httptest.NewRequest(http.MethodGet, "http://caslink.test/sitemap.xml", nil))
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "/server/about") || strings.Contains(body, "/server/help</loc>") || strings.Contains(body, "/</loc>") {
		t.Fatalf("sitemap status/body does not follow robots rules: %d %q", w.Code, body)
	}
}

// TestServerWellKnownSecurityTxtDefaultContact verifies the required generated
// report contact and policy URL.
func TestServerWellKnownSecurityTxtDefaultContact(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Domains = []string{"caslink.casapps.us"}
	s := newTestServer(t, cfg)

	r := httptest.NewRequest(http.MethodGet, "http://caslink.casapps.us/.well-known/security.txt", nil)
	w := httptest.NewRecorder()
	s.wellKnownSecurityTxt(w, r)

	body := w.Body.String()
	if !strings.Contains(body, "Contact: http://caslink.casapps.us/server/contact?security_id=") {
		t.Errorf("expected generated security report contact, body=%q", body)
	}
	if !strings.Contains(body, "Policy: http://caslink.casapps.us/server/security/policy") {
		t.Errorf("expected the security policy URL, body=%q", body)
	}
}

// TestServerWellKnownSecurityTxtConfiguredContactAndSSL verifies a configured
// security email and the request-derived HTTPS URLs.
func TestServerWellKnownSecurityTxtConfiguredContactAndSSL(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Domains = []string{"caslink.casapps.us"}
	cfg.Server.Contact.Security.Email = "security@caslink.casapps.us"
	cfg.Server.SSL.Enabled = true
	s := newTestServer(t, cfg)

	r := httptest.NewRequest(http.MethodGet, "https://caslink.casapps.us/.well-known/security.txt", nil)
	w := httptest.NewRecorder()
	s.wellKnownSecurityTxt(w, r)

	body := w.Body.String()
	if !strings.Contains(body, "Contact: mailto:security@caslink.casapps.us") {
		t.Errorf("expected configured security contact, body=%q", body)
	}
	if !strings.Contains(body, "Policy: https://caslink.casapps.us/server/security/policy") {
		t.Errorf("expected the security policy URL, body=%q", body)
	}
}

func TestServerWellKnownSecurityTxtUsesAdminOverrides(t *testing.T) {
	cfg := &config.ServerConfig{}
	s := newTestServer(t, cfg)
	if err := s.store.SetConfigValue("web.security.contact", `["mailto:security@example.test"]`, "test"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetConfigValue("web.security.expires", "2030-01-02T03:04:05Z", "test"); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.wellKnownSecurityTxt(w, httptest.NewRequest(http.MethodGet, "http://caslink.test/.well-known/security.txt", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Contact: mailto:security@example.test") || !strings.Contains(w.Body.String(), "Expires: 2030-01-02T03:04:05Z") {
		t.Fatalf("security.txt status/body = %d %q", w.Code, w.Body.String())
	}
}

func TestServerWellKnownPGPKeyAndSecurityTxtFollowKeypairExistence(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"example.com"}
	s := newTestServer(t, cfg)
	keyRequest := httptest.NewRequest(http.MethodGet, "http://example.com/.well-known/pgp-key.asc", nil)
	keyResponse := httptest.NewRecorder()
	s.wellKnownPGPKey(keyResponse, keyRequest)
	if keyResponse.Code != http.StatusNotFound {
		t.Fatalf("PGP key without a keypair returned %d, want 404", keyResponse.Code)
	}

	securityResponse := httptest.NewRecorder()
	s.wellKnownSecurityTxt(securityResponse, httptest.NewRequest(http.MethodGet, "http://example.com/.well-known/security.txt", nil))
	if strings.Contains(securityResponse.Body.String(), "Encryption:") {
		t.Fatalf("security.txt advertised a missing PGP key: %q", securityResponse.Body.String())
	}

	manager, err := securitykey.NewManager(t.TempDir(), []byte("server-well-known-pgp-test-secret-32-bytes"), nil)
	if err != nil {
		t.Fatalf("create PGP manager: %v", err)
	}
	if _, err := manager.Generate(t.Context(), "caslink well-known test"); err != nil {
		t.Fatalf("generate PGP key: %v", err)
	}
	s.pgpManager = manager

	keyResponse = httptest.NewRecorder()
	s.wellKnownPGPKey(keyResponse, keyRequest)
	if keyResponse.Code != http.StatusOK || keyResponse.Header().Get("Content-Type") != "application/pgp-keys; charset=utf-8" || keyResponse.Body.Len() == 0 {
		t.Fatalf("PGP key with keypair response status=%d content-type=%q bytes=%d", keyResponse.Code, keyResponse.Header().Get("Content-Type"), keyResponse.Body.Len())
	}

	securityResponse = httptest.NewRecorder()
	s.wellKnownSecurityTxt(securityResponse, httptest.NewRequest(http.MethodGet, "http://example.com/.well-known/security.txt", nil))
	if !strings.Contains(securityResponse.Body.String(), "Encryption: http://example.com/.well-known/pgp-key.asc") {
		t.Fatalf("security.txt omitted available PGP key: %q", securityResponse.Body.String())
	}
}

// TestServerWellKnownACMEChallengeNilManagerReturns404 verifies the
// handler falls back to 404 (so ACME can fall back to DNS-01) when no
// autocert.Manager is active.
func TestServerWellKnownACMEChallengeNilManagerReturns404(t *testing.T) {
	s := newTestServer(t, nil)

	r := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/token123", nil)
	w := httptest.NewRecorder()
	s.wellKnownACMEChallenge(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestServerACMEChallengeProvidersUseExistingListeners(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.SSL.LetsEncrypt.Challenge = "http-01"
	s := &Server{config: cfg}
	if err := s.Present(context.Background(), "example.com", "token123", "token123.key-auth"); err != nil {
		t.Fatalf("present HTTP-01 challenge: %v", err)
	}
	r := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/token123", nil)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("token", "token123")
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeContext))
	w := httptest.NewRecorder()
	s.wellKnownACMEChallenge(w, r)
	if w.Code != http.StatusOK || w.Body.String() != "token123.key-auth" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("HTTP-01 response status=%d body=%q cache-control=%q", w.Code, w.Body.String(), w.Header().Get("Cache-Control"))
	}
	if err := s.CleanUp(context.Background(), "example.com", "token123", "token123.key-auth"); err != nil {
		t.Fatalf("clean up HTTP-01 challenge: %v", err)
	}
	if _, ok := s.acmeHTTPChallenge("token123"); ok {
		t.Fatal("HTTP-01 challenge remained available after cleanup")
	}

	cfg.Server.SSL.LetsEncrypt.Challenge = "tls-alpn-01"
	if err := s.Present(context.Background(), "example.com", "token456", "token456.key-auth"); err != nil {
		t.Fatalf("present TLS-ALPN-01 challenge: %v", err)
	}
	challengeCert := s.tlsALPNChallengeCertificate("EXAMPLE.COM")
	if challengeCert == nil || len(challengeCert.Certificate) == 0 {
		t.Fatal("TLS-ALPN-01 challenge certificate was not available by normalized host")
	}
	leaf, err := x509.ParseCertificate(challengeCert.Certificate[0])
	if err != nil || leaf.VerifyHostname("example.com") != nil {
		t.Fatalf("TLS-ALPN-01 challenge certificate leaf = %v, parse error = %v", leaf, err)
	}
	if err := s.CleanUp(context.Background(), "example.com", "token456", "token456.key-auth"); err != nil {
		t.Fatalf("clean up TLS-ALPN-01 challenge: %v", err)
	}
	if s.tlsALPNChallengeCertificate("example.com") != nil {
		t.Fatal("TLS-ALPN-01 challenge remained available after cleanup")
	}
}

// TestServerHandleRootRedirectsToSetupWhenNoAdmin verifies a fresh store
// (no Server Admin created yet) redirects to the registered admin setup page.
func TestServerHandleRootRedirectsToSetupWhenNoAdmin(t *testing.T) {
	s := newTestServer(t, nil)

	r := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	s.handleRoot(w, r)

	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusFound)
	}
	if loc := w.Header().Get("Location"); loc != "/server/administration/setup" {
		t.Errorf("Location = %q, want /server/administration/setup", loc)
	}
}

// TestServerWellKnownChangePasswordNoSessionRedirectsToForgot verifies a
// request with no (or an invalid) user_session cookie is sent to the
// password-reset flow rather than the authenticated change-password page.
func TestServerWellKnownChangePasswordNoSessionRedirectsToForgot(t *testing.T) {
	s := newTestServer(t, nil)

	r := httptest.NewRequest(http.MethodGet, "/.well-known/change-password", nil)
	w := httptest.NewRecorder()
	s.wellKnownChangePassword(w, r)

	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusFound)
	}
	if loc := w.Header().Get("Location"); loc != "/server/auth/password/forgot" {
		t.Errorf("Location = %q, want /server/auth/password/forgot", loc)
	}
}

// TestServerWellKnownChangePasswordInvalidCookieRedirectsToForgot verifies
// a present-but-invalid session cookie is treated the same as no cookie.
func TestServerWellKnownChangePasswordInvalidCookieRedirectsToForgot(t *testing.T) {
	s := newTestServer(t, nil)

	r := httptest.NewRequest(http.MethodGet, "/.well-known/change-password", nil)
	r.AddCookie(&http.Cookie{Name: "user_session", Value: "does-not-exist"})
	w := httptest.NewRecorder()
	s.wellKnownChangePassword(w, r)

	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusFound)
	}
	if loc := w.Header().Get("Location"); loc != "/server/auth/password/forgot" {
		t.Errorf("Location = %q, want /server/auth/password/forgot", loc)
	}
}

func TestConsumeStartupDisclosureReturnsEachSecretOnlyOnce(t *testing.T) {
	s := &Server{
		startupAdminToken:  "adm_once",
		startupSetupToken:  "setup_once",
		startupSetupNeeded: true,
	}
	adminToken, setupToken, setupNeeded := s.ConsumeStartupDisclosure()
	if adminToken != "adm_once" || setupToken != "setup_once" || !setupNeeded {
		t.Fatalf("first disclosure = (%q, %q, %t)", adminToken, setupToken, setupNeeded)
	}
	adminToken, setupToken, setupNeeded = s.ConsumeStartupDisclosure()
	if adminToken != "" || setupToken != "" || setupNeeded {
		t.Fatalf("second disclosure = (%q, %q, %t), want empty", adminToken, setupToken, setupNeeded)
	}
}

func TestStartupOperatorTokenDisclosesOnlyNewlyGeneratedToken(t *testing.T) {
	if got := startupOperatorToken(false, "adm_existing"); got != "" {
		t.Fatalf("existing token disclosure = %q, want empty", got)
	}
	if got := startupOperatorToken(true, "adm_new"); got != "adm_new" {
		t.Fatalf("new token disclosure = %q, want adm_new", got)
	}
}

func TestUnreadableSecretsFailClosedWithoutMutationAndRecoverOnRestart(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"config", "data", "logs", "backups"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatalf("create %s directory: %v", name, err)
		}
	}
	configDir := filepath.Join(root, "config")
	secretsPath := filepath.Join(configDir, "secrets.yml")
	privateValue := "adm_" + strings.Repeat("X", 32)
	malformed := []byte("server:\n  operator_token: [" + privateValue + "\n")
	if err := os.WriteFile(secretsPath, malformed, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"caslink.test"}
	cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cfg.Server.Contact.Admin.WebhooksDiscord = "https://example.test/webhook"
	newServer := func() *Server {
		t.Helper()
		srv, err := New(cfg, mode.Development, filepath.Join(root, "data"), filepath.Join(root, "logs"), "", (*logger.Logger)(nil), "test", "test-commit", "test-date", "", configDir, filepath.Join(root, "backups"))
		if err != nil {
			t.Fatalf("construct server: %v", err)
		}
		return srv
	}

	var startupLogs bytes.Buffer
	originalLogOutput := log.Writer()
	log.SetOutput(&startupLogs)
	srv := newServer()
	log.SetOutput(originalLogOutput)
	firstServer := srv
	t.Cleanup(func() {
		if firstServer != nil {
			_ = firstServer.Stop()
		}
	})
	if !strings.Contains(startupLogs.String(), "yaml: line ") || strings.Contains(startupLogs.String(), privateValue) {
		t.Fatalf("secrets parse log must include the line and omit values: %q", startupLogs.String())
	}
	health := httptest.NewRecorder()
	healthRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	healthRequest.Host = "127.0.0.1"
	healthRequest.RemoteAddr = "127.0.0.1:12345"
	healthRequest.Header.Set("Accept", "application/json")
	srv.router.ServeHTTP(health, healthRequest)
	var healthBody struct {
		Status         string   `json:"status"`
		DegradedReason []string `json:"degraded_reasons"`
	}
	if err := json.Unmarshal(health.Body.Bytes(), &healthBody); err != nil {
		t.Fatalf("decode health response: %v; body=%s", err, health.Body.String())
	}
	if healthBody.Status != "degraded" || !strings.Contains(strings.Join(healthBody.DegradedReason, ","), "secrets_unreadable") {
		t.Fatalf("health = %+v, want degraded secrets_unreadable", healthBody)
	}
	operator := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/"+srv.adminPath+"/status", nil)
	request.Host = "127.0.0.1"
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("Authorization", "Bearer adm_"+strings.Repeat("A", 32))
	srv.router.ServeHTTP(operator, request)
	if operator.Code != http.StatusUnauthorized {
		t.Fatalf("operator status request = %d, want 401", operator.Code)
	}
	if data, err := os.ReadFile(secretsPath); err != nil || string(data) != string(malformed) {
		t.Fatalf("unreadable secrets changed: data=%q err=%v", data, err)
	}
	if _, err := os.Stat(filepath.Join(configDir, "setup_token.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("setup credential was created while secrets were unreadable: %v", err)
	}
	if err := srv.Stop(); err != nil {
		t.Fatalf("stop degraded server: %v", err)
	}
	firstServer = nil

	token := "adm_" + strings.Repeat("B", 32)
	repaired := []byte("server:\n  operator_token: " + token + "\n")
	if err := os.WriteFile(secretsPath, repaired, 0600); err != nil {
		t.Fatal(err)
	}
	srv = newServer()
	t.Cleanup(func() { _ = srv.Stop() })
	operator = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/"+srv.adminPath+"/status", nil)
	request.Host = "127.0.0.1"
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("Authorization", "Bearer "+token)
	srv.router.ServeHTTP(operator, request)
	if operator.Code != http.StatusOK {
		t.Fatalf("repaired operator status request = %d, want 200: %s", operator.Code, operator.Body.String())
	}
}
