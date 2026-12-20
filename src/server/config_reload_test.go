package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
)

func loadConfigWithStartupPaths(t *testing.T, configDir string) *config.ServerConfig {
	t.Helper()
	cfg, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		t.Fatalf("load server configuration: %v", err)
	}
	startup, err := config.Load([]string{"--config", configDir})
	if err != nil {
		t.Fatalf("resolve startup paths: %v", err)
	}
	cfg.Paths = startup.Paths
	return cfg
}

func TestRestartRequiredConfigChangesClassifiesOnlyRestartSettings(t *testing.T) {
	initial := config.DefaultConfig()
	updated := *initial
	updated.Server = initial.Server
	updated.Server.Port++
	updated.Server.SSL = initial.Server.SSL
	updated.Server.SSL.Enabled = !initial.Server.SSL.Enabled
	updated.Server.SSL.LetsEncrypt = initial.Server.SSL.LetsEncrypt
	updated.Server.SSL.LetsEncrypt.Email = "ops@example.test"
	updated.Server.AdminPath = "control"
	updated.Logs = initial.Logs
	updated.Logs.Level = "debug"
	updated.Logs.Audit = initial.Logs.Audit
	updated.Logs.Audit.Filename = "events.log"
	updated.Server.Database = initial.Server.Database
	updated.Server.Database.Driver = "postgres"
	updated.Paths = initial.Paths
	updated.Paths.Data = "/new/data"

	want := []string{"data.dir", "db.driver", "log.audit.file", "server.port", "ssl.enabled"}
	if got := restartRequiredConfigChanges(initial, &updated); !reflect.DeepEqual(got, want) {
		t.Fatalf("restart-required changes = %v, want %v", got, want)
	}
	if got := restartRequiredConfigChanges(&updated, initial); !reflect.DeepEqual(got, want) {
		t.Fatalf("restart-required changes are not symmetric: %v, want %v", got, want)
	}
}

func TestHTTPSPortChangeIsReportedAsRestartRequiredServerPort(t *testing.T) {
	initial := config.DefaultConfig()
	initial.Server.Port = 8080
	initial.Server.HTTPSPort = 8443
	updated := *initial
	updated.Server = initial.Server
	updated.Server.HTTPSPort = 9443

	want := []string{"server.port"}
	if got := restartRequiredConfigChanges(initial, &updated); !reflect.DeepEqual(got, want) {
		t.Fatalf("restart-required changes = %v, want %v", got, want)
	}
	if got := changedConfigKeys(initial, &updated); !reflect.DeepEqual(got, want) {
		t.Fatalf("changed config keys = %v, want %v", got, want)
	}
}

func TestConfigErrorLocationExtractsLineAndColumnWithoutMessage(t *testing.T) {
	line, column := configErrorLocation(errors.New("invalid source line 12: column 7: hidden-value"))
	if line != 12 || column != 7 {
		t.Fatalf("config error location = (%d, %d), want (12, 7)", line, column)
	}
}

func TestAuditConfigReloadRejectedOmitsErrorContents(t *testing.T) {
	logDir := t.TempDir()
	appLogger, err := logger.New(logDir, false)
	if err != nil {
		t.Fatalf("create test logger: %v", err)
	}
	server := &Server{configDir: "/private/config", log: appLogger}
	server.auditConfigReloadRejected([]string{"/private/config/server.yml"}, nil, errors.New("line 9: secret-value"))
	appLogger.Close()
	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !bytes.Contains(data, []byte(`"event":"config.reload_rejected"`)) || !bytes.Contains(data, []byte(`"line":9`)) {
		t.Fatalf("audit log is missing the reload rejection and parse line: %s", data)
	}
	if bytes.Contains(data, []byte("secret-value")) || !bytes.Contains(data, []byte(`"rejected_keys":[]`)) {
		t.Fatalf("audit log exposed error content or omitted empty key list: %s", data)
	}
}

func TestApplyReloadableSettingsUpdatesRateLimitPolicy(t *testing.T) {
	server := &Server{rateLimiter: NewRateLimiter()}
	updated := config.DefaultConfig()
	updated.RateLimit.Read.Requests = 37
	if err := server.applyReloadableSettings(updated); err != nil {
		t.Fatalf("apply reloadable settings: %v", err)
	}
	policy, _, _, _ := server.rateLimiter.getPolicyAndAuth()
	if policy.Read.Requests != 37 {
		t.Fatalf("live read rate limit = %d, want 37", policy.Read.Requests)
	}
}

func TestApplyReloadableSettingsUpdatesTrustedProxyPolicy(t *testing.T) {
	resolver := config.NewTrustedProxyResolver(nil)
	server := &Server{trustedProxies: resolver}
	updated := config.DefaultConfig()
	updated.Server.TrustedProxies.Additional = []string{"203.0.113.0/24"}
	updated.Server.TrustedProxies.ClientIPHeader = "X-Real-IP"
	updated.Proxy = config.ProxyConfigFromTrustedProxies(updated.Server.TrustedProxies)
	if err := server.applyReloadableSettings(updated); err != nil {
		t.Fatalf("apply reloadable settings: %v", err)
	}
	if !resolver.IsTrusted("203.0.113.11") || resolver.ClientIPHeader() != "X-Real-IP" {
		t.Fatalf("live proxy config was not applied: trusted=%t header=%q", resolver.IsTrusted("203.0.113.11"), resolver.ClientIPHeader())
	}
	if got := unappliedReloadConfigKeys(config.DefaultConfig(), updated); len(got) != 0 {
		t.Fatalf("reloadable proxy settings were classified as unapplied: %v", got)
	}
}

func TestWatchedConfigChangeRecomputesAndClearsRestartRequirements(t *testing.T) {
	configDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	initial := loadConfigWithStartupPaths(t, configDir)
	server := &Server{configDir: configDir, config: initial, initialConfig: *initial}
	server.setRestartRequiredKeys("ssl.enabled")
	if err := os.WriteFile(serverPath, []byte("server:\n  port: 9090\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := server.handleWatchedConfigChange(context.Background(), []string{serverPath}); err != nil {
		t.Fatalf("reload changed configuration: %v", err)
	}
	if got := server.restartRequiredKeysSnapshot(); !reflect.DeepEqual(got, []string{"server.port"}) {
		t.Fatalf("restart reasons after port change = %v", got)
	}
	if err := os.WriteFile(serverPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := server.handleWatchedConfigChange(context.Background(), []string{serverPath}); err != nil {
		t.Fatalf("reload reverted configuration: %v", err)
	}
	if got := server.restartRequiredKeysSnapshot(); len(got) != 0 {
		t.Fatalf("restart reasons after reverting port = %v, want none", got)
	}
}

func TestFirstRunEncryptionKeyIsStableDuringConfigurationReload(t *testing.T) {
	configDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	initial := loadConfigWithStartupPaths(t, configDir)
	if stored, found, err := config.GetSecretValue(configDir, "security.encryption_key"); err != nil || !found || stored != initial.Server.Security.EncryptionKey {
		t.Fatalf("generated encryption key was not persisted: found=%t matches_config=%t error=%v", found, stored == initial.Server.Security.EncryptionKey, err)
	}
	server := &Server{configDir: configDir, config: initial, initialConfig: *initial}
	if err := os.WriteFile(serverPath, []byte("server:\n  port: 8081\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := server.handleWatchedConfigChange(context.Background(), []string{serverPath}); err != nil {
		t.Fatalf("reload changed configuration: %v", err)
	}
	if got := server.restartRequiredKeysSnapshot(); !reflect.DeepEqual(got, []string{"server.port"}) {
		t.Fatalf("restart reasons after port change = %v", got)
	}
}

func TestWatchedDirectoryChangeRequiresRestart(t *testing.T) {
	configDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	firstData := filepath.Join(configDir, "data-one")
	secondData := filepath.Join(configDir, "data-two")
	backupPath := filepath.Join(configDir, "backups")
	initialConfig := "data:\n  dir: " + firstData + "\nbackup:\n  dir: " + backupPath + "\n"
	if err := os.WriteFile(serverPath, []byte(initialConfig), 0600); err != nil {
		t.Fatal(err)
	}
	initial := loadConfigWithStartupPaths(t, configDir)
	server := &Server{configDir: configDir, config: initial, initialConfig: *initial}
	updatedConfig := "data:\n  dir: " + secondData + "\nbackup:\n  dir: " + backupPath + "\n"
	if err := os.WriteFile(serverPath, []byte(updatedConfig), 0600); err != nil {
		t.Fatal(err)
	}
	if err := server.handleWatchedConfigChange(context.Background(), []string{serverPath}); err != nil {
		t.Fatalf("reload changed data directory: %v", err)
	}
	if got := server.restartRequiredKeysSnapshot(); !reflect.DeepEqual(got, []string{"data.dir"}) {
		t.Fatalf("restart reasons after data directory change = %v", got)
	}
}

func TestWatchedConfigChangeAuditsChangedKeysOnly(t *testing.T) {
	configDir := t.TempDir()
	logDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	appLogger, err := logger.New(logDir, false)
	if err != nil {
		t.Fatalf("create test logger: %v", err)
	}
	defer appLogger.Close()
	initial := loadConfigWithStartupPaths(t, configDir)
	server := &Server{configDir: configDir, config: initial, initialConfig: *initial, log: appLogger}
	for _, content := range []string{
		"server:\n  port: 8080\nlog:\n  level: debug\n",
		"server:\n  port: 8080\nlog:\n  level: debug\n  debug:\n    enabled: true\n",
	} {
		if err := os.WriteFile(serverPath, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if err := server.handleWatchedConfigChange(context.Background(), []string{serverPath}); err != nil {
			t.Fatalf("reload configuration: %v", err)
		}
	}
	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !bytes.Contains(data, []byte(`"event":"config.file_changed"`)) ||
		!bytes.Contains(data, []byte(`"changed_keys":["log.level"]`)) ||
		!bytes.Contains(data, []byte(`"changed_keys":["log.debug.enabled"]`)) {
		t.Fatalf("audit log omitted changed configuration keys: %s", data)
	}
	if bytes.Contains(data, []byte(`"value":"debug"`)) || bytes.Contains(data, []byte(`"value":true`)) {
		t.Fatalf("audit log exposed configuration values: %s", data)
	}
}

func TestWatchedConfigChangeRejectsSettingsWithoutReloadHandler(t *testing.T) {
	configDir := t.TempDir()
	logDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	appLogger, err := logger.New(logDir, false)
	if err != nil {
		t.Fatalf("create test logger: %v", err)
	}
	defer appLogger.Close()
	initial := loadConfigWithStartupPaths(t, configDir)
	server := &Server{configDir: configDir, config: initial, initialConfig: *initial, log: appLogger}
	if err := os.WriteFile(serverPath, []byte("server:\n  port: 8080\n  admin_path: changed-admin\n"), 0600); err != nil {
		t.Fatal(err)
	}
	server.setRestartRequiredKeys("ssl.enabled")
	if err := server.handleWatchedConfigChange(context.Background(), []string{serverPath}); err == nil {
		t.Fatal("reload accepted admin_path without the required route replacement handler")
	}
	if got := server.restartRequiredKeysSnapshot(); !reflect.DeepEqual(got, []string{"ssl.enabled"}) {
		t.Fatalf("rejected edit changed restart reasons: %v", got)
	}
	if server.adminPath != "" || server.config.Server.AdminPath != initial.Server.AdminPath {
		t.Fatal("rejected reload changed the active admin route configuration")
	}
	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !bytes.Contains(data, []byte(`"event":"config.reload_rejected"`)) || !bytes.Contains(data, []byte(`"rejected_keys":["server.admin_path"]`)) {
		t.Fatalf("audit log omitted rejected setting names: %s", data)
	}
	if bytes.Contains(data, []byte("changed-admin")) {
		t.Fatalf("audit log exposed a rejected configuration value: %s", data)
	}
}

func TestWatchedSecretsChangeClassifiesDatabaseCredentialRestart(t *testing.T) {
	configDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	seeded, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		t.Fatalf("seed initial configuration: %v", err)
	}
	if err := config.SetSecretConfigValues(configDir, map[string]any{
		"security.encryption_key":         seeded.Server.Security.EncryptionKey,
		"security.encryption_key_version": seeded.Server.Security.EncryptionKeyVersion,
	}); err != nil {
		t.Fatalf("preserve generated encryption key: %v", err)
	}
	if err := config.SetSecretValue(configDir, "server.token", "adm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); err != nil {
		t.Fatalf("set operator token: %v", err)
	}
	if err := config.SetSecretValue(configDir, "db.password", "before"); err != nil {
		t.Fatalf("set initial database password: %v", err)
	}
	if err := os.Chmod(secretsPath, 0600); err != nil {
		t.Fatal(err)
	}
	initial, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		t.Fatalf("load initial configuration: %v", err)
	}
	startup, err := config.Load([]string{"--config", configDir})
	if err != nil {
		t.Fatalf("resolve startup paths: %v", err)
	}
	initial.Paths = startup.Paths
	server := &Server{configDir: configDir, config: initial, initialConfig: *initial}
	if err := config.SetSecretValue(configDir, "db.password", "after"); err != nil {
		t.Fatal(err)
	}
	if err := server.handleWatchedConfigChange(context.Background(), []string{secretsPath}); err != nil {
		t.Fatalf("reload changed secrets: %v", err)
	}
	if got := server.restartRequiredKeysSnapshot(); !reflect.DeepEqual(got, []string{"db.password"}) {
		t.Fatalf("restart reasons after database secret change = %v", got)
	}
}

func TestReloadOperatorSecretRetainsLastGoodAndActivatesRepair(t *testing.T) {
	configDir := t.TempDir()
	oldToken := "adm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	newToken := "adm_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	oldHash := sha256.Sum256([]byte(oldToken))
	server := &Server{configDir: configDir, operatorTokenHash: oldHash[:], healthDegradedReasons: []string{"secrets_unreadable"}}

	secretsPath := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server: [\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := server.reloadOperatorSecret(); err == nil {
		t.Fatal("expected malformed secrets file to fail reload")
	}
	if got := server.operatorHashSnapshot(); !bytes.Equal(got, oldHash[:]) {
		t.Fatal("malformed edit did not retain the last good operator hash")
	}
	if got := server.degradedReasonsSnapshot(); len(got) != 1 || got[0] != "secrets_unreadable" {
		t.Fatalf("degraded reasons = %v, want secrets_unreadable", got)
	}

	if err := os.WriteFile(secretsPath, []byte("server:\n  token: "+newToken+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := server.reloadOperatorSecret(); err != nil {
		t.Fatalf("reload repaired secrets: %v", err)
	}
	newHash := sha256.Sum256([]byte(newToken))
	if got := server.operatorHashSnapshot(); !bytes.Equal(got, newHash[:]) {
		t.Fatal("repaired token hash was not activated")
	}
	if got := server.degradedReasonsSnapshot(); len(got) != 0 {
		t.Fatalf("degraded reasons after repair = %v", got)
	}

	handler := BearerAuthMiddlewareWithOperatorSource(nil, server.operatorHashSnapshot)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, test := range []struct {
		token string
		want  int
	}{{oldToken, http.StatusUnauthorized}, {newToken, http.StatusNoContent}} {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.Header.Set("Authorization", "Bearer "+test.token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.want {
			t.Errorf("token request status = %d, want %d", response.Code, test.want)
		}
	}
}

func TestReloadOperatorSecretDisablesInvalidToken(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(path, []byte("server:\n  token: invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	server := &Server{configDir: configDir, operatorTokenHash: make([]byte, sha256.Size)}
	if err := server.reloadOperatorSecret(); err != nil {
		t.Fatal(err)
	}
	if got := server.operatorHashSnapshot(); len(got) != 0 {
		t.Fatalf("invalid token left operator hash of length %d", len(got))
	}
	if got := server.degradedReasonsSnapshot(); len(got) != 1 || got[0] != "server_token_invalid" {
		t.Fatalf("degraded reasons = %v, want server_token_invalid", got)
	}
}

func TestFileWatcherActivatesRepairedOperatorSecret(t *testing.T) {
	configDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	oldToken := "adm_dddddddddddddddddddddddddddddddd"
	newToken := "adm_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	oldHash := sha256.Sum256([]byte(oldToken))
	initial := loadConfigWithStartupPaths(t, configDir)
	if err := config.SetSecretValue(configDir, "server.token", oldToken); err != nil {
		t.Fatal(err)
	}
	server := &Server{configDir: configDir, operatorTokenHash: oldHash[:], config: initial, initialConfig: *initial}
	watcher := config.NewFileWatcher(configDir, "", 10*time.Millisecond, server.handleWatchedConfigChange)
	ctx, cancel := context.WithCancel(context.Background())
	server.configWatcher = watcher
	server.watcherCancel = cancel
	defer func() {
		cancel()
		waitCtx, waitCancel := context.WithTimeout(context.Background(), time.Second)
		defer waitCancel()
		if err := watcher.Wait(waitCtx); err != nil {
			t.Errorf("wait for configuration watcher: %v", err)
		}
	}()
	if err := watcher.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := config.SetSecretValue(configDir, "server.token", newToken); err != nil {
		t.Fatal(err)
	}
	newHash := sha256.Sum256([]byte(newToken))
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for !bytes.Equal(server.operatorHashSnapshot(), newHash[:]) {
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatal("watcher did not activate the repaired operator token")
		}
	}
	if err := server.stopConfigWatcher(); err != nil {
		t.Fatalf("stop configuration watcher: %v", err)
	}
	if server.configWatcher != nil || server.watcherCancel != nil {
		t.Fatal("stopped watcher references were not cleared")
	}
}
