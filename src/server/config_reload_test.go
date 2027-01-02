package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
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
	updated.Server.Mode = "development"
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
	updated.Paths.Cache = "/new/cache"
	updated.Paths.Log = "/new/logs"
	updated.Paths.Backup = "/new/backups"

	want := []string{"backup.dir", "cache.dir", "data.dir", "db.driver", "logging.audit_log.file", "logging.dir", "server.mode", "server.port", "ssl.enabled"}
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

func TestSSLModeChangeRequiresRestartEvenWhenResolvedStateIsSame(t *testing.T) {
	initial := config.DefaultConfig()
	initial.Server.SSL.EnabledMode = "auto"
	initial.Server.SSL.Enabled = false
	updated := *initial
	updated.Server = initial.Server
	updated.Server.SSL.EnabledMode = "false"
	updated.SSL = updated.Server.SSL

	want := []string{"ssl.enabled"}
	if got := restartRequiredConfigChanges(initial, &updated); !reflect.DeepEqual(got, want) {
		t.Fatalf("restart-required changes = %v, want %v", got, want)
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
	if !bytes.Contains(data, []byte(`"event_code":"config.reload_rejected"`)) || !bytes.Contains(data, []byte(`"line":9`)) {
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
	updated.RateLimit.MaxActiveRequests = 1
	if err := server.applyReloadableSettings(updated); err != nil {
		t.Fatalf("apply reloadable settings: %v", err)
	}
	policy, _, _, _ := server.rateLimiter.getPolicyAndAuth()
	if policy.Read.Requests != 37 || policy.MaxActiveRequests != 1 {
		t.Fatalf("live rate-limit policy = %+v, want read requests 37 and active requests 1", policy)
	}
	server.rateLimiter.mu.Lock()
	activeLimit := server.rateLimiter.maxActiveRequests
	server.rateLimiter.mu.Unlock()
	if activeLimit != 1 {
		t.Fatalf("live active request limit = %d, want 1", activeLimit)
	}
}

func TestApplyReloadableSettingsUpdatesReservedUsernames(t *testing.T) {
	current := config.DefaultConfig()
	authService := service.NewAuthService(nil)
	server := &Server{config: current, authService: authService}
	updated := config.DefaultConfig()
	updated.User.ReservedNames = []string{"reserved-handle"}
	updated.Server.Users.ReservedNames = []string{"reserved-handle"}
	if changed := unappliedReloadConfigKeys(current, updated); len(changed) != 0 {
		t.Fatalf("reserved-user setting was classified as non-reloadable: %v", changed)
	}
	if err := server.applyReloadableSettings(updated); err != nil {
		t.Fatalf("apply reloadable settings: %v", err)
	}
	if len(server.config.User.ReservedNames) != 1 || server.config.User.ReservedNames[0] != "reserved-handle" {
		t.Fatalf("reloaded user config = %v", server.config.User.ReservedNames)
	}
	if err := authService.ExternalUsernameAvailable(context.Background(), "reserved-handle", false); err == nil {
		t.Fatal("reloaded AuthService accepted a configured reserved username")
	}
}

func TestApplyReloadableSettingsUpdatesHealthRootAlias(t *testing.T) {
	current := config.DefaultConfig()
	server := &Server{config: current}
	updated := config.DefaultConfig()
	updated.Healthz.RootAlias = true
	if changed := unappliedReloadConfigKeys(current, updated); len(changed) != 0 {
		t.Fatalf("health root alias was classified as non-reloadable: %v", changed)
	}
	if err := server.applyReloadableSettings(updated); err != nil {
		t.Fatalf("apply reloadable settings: %v", err)
	}
	if !server.rootHealthAlias.Load() || !server.config.Healthz.RootAlias {
		t.Fatal("reloaded health root alias was not applied to the live route and config")
	}
}

func TestApplyReloadableSettingsUpdatesSecurityHeaderPolicy(t *testing.T) {
	initial := config.DefaultConfig()
	server := &Server{}
	server.webHeaders.Store(&initial.Web.Headers)
	updated := config.DefaultConfig()
	updated.Web.Headers.COOP = "same-origin-allow-popups"
	updated.Web.Headers.COEP = "require-corp"
	if got := unappliedReloadConfigKeys(initial, updated); len(got) != 0 {
		t.Fatalf("security header settings were classified as unapplied: %v", got)
	}
	if err := server.applyReloadableSettings(updated); err != nil {
		t.Fatalf("apply reloadable settings: %v", err)
	}
	got := server.webHeaders.Load()
	if got == nil || got.COOP != "same-origin-allow-popups" || got.COEP != "require-corp" {
		t.Fatalf("live security header policy = %+v", got)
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

func TestApplyReloadableSettingsRefreshesAllowlistSeeds(t *testing.T) {
	st := newSchemaTestStore(t)
	current := config.DefaultConfig()
	lookup := NewAllowlistLookup()
	server := &Server{store: st, config: current, allowlist: lookup}
	updated := config.DefaultConfig()
	seed := []config.AllowlistConfigEntry{{CIDR: "192.0.2.0/24", Description: "office"}}
	updated.Security.Allowlist = seed
	updated.Server.Security.Allowlist = append([]config.AllowlistConfigEntry{}, seed...)
	if changed := unappliedReloadConfigKeys(current, updated); len(changed) != 0 {
		t.Fatalf("allowlist seed change was classified as non-reloadable: %v", changed)
	}
	if err := server.applyReloadableSettings(updated); err != nil {
		t.Fatalf("apply allowlist config: %v", err)
	}
	if !lookup.Contains(netip.MustParseAddr("192.0.2.14")) || current.Security.Allowlist[0].CIDR != seed[0].CIDR {
		t.Fatal("live allowlist seed was not applied to the runtime and admin configuration")
	}
}

func TestReloadAllowlistSkipsBroadSeedsAndKeepsFirstNormalizedDuplicate(t *testing.T) {
	st := newSchemaTestStore(t)
	lookup := NewAllowlistLookup()
	server := &Server{store: st, config: config.DefaultConfig(), allowlist: lookup}
	updated := config.DefaultConfig()
	updated.Security.Allowlist = []config.AllowlistConfigEntry{
		{CIDR: "0.0.0.0/0", Description: "invalid broad range"},
		{CIDR: "192.0.2.4/24", Description: "first description"},
		{CIDR: "192.0.2.0/24", Description: "duplicate description"},
	}
	if err := server.reloadAllowlistFrom(updated); err != nil {
		t.Fatalf("reload allowlist: %v", err)
	}
	if lookup.Count() != 1 {
		t.Fatalf("allowlist count = %d, want one normalized valid entry", lookup.Count())
	}
	if lookup.Contains(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("overly broad config seed was loaded")
	}
	entry, matched := lookup.Match(netip.MustParseAddr("192.0.2.9"))
	if !matched || entry.CIDR != "192.0.2.0/24" || entry.Description != "first description" {
		t.Fatalf("normalized duplicate match = %+v, found=%t", entry, matched)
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

func TestClusterAssetWatcherWritesRowsAndAppliesDatabaseSnapshot(t *testing.T) {
	base := newSchemaTestStore(t)
	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: 0, DialTimeout: 100 * time.Millisecond})
	t.Cleanup(func() { _ = cache.Close() })
	clusterStore := store.NewTestClusterStoreFromStore(base, "postgres", "redis", cache)
	if _, err := clusterStore.ServerDB.Exec(`CREATE TABLE srv_security_allowlist (cidr TEXT PRIMARY KEY, description TEXT NOT NULL, added_at TEXT NOT NULL, added_by TEXT NOT NULL)`); err != nil {
		t.Fatalf("create cluster allowlist test table: %v", err)
	}
	configDir := t.TempDir()
	dataDir := t.TempDir()
	assetsDir := filepath.Join(dataDir, "assets")
	if err := os.Mkdir(assetsDir, 0700); err != nil {
		t.Fatal(err)
	}
	serverPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	initial := loadConfigWithStartupPaths(t, configDir)
	cluster := service.NewClusterService(clusterStore)
	cluster.SetLocalIdentity(service.NodeIdentity{ID: "node-a"})
	s := &Server{store: clusterStore, configDir: configDir, dataDir: dataDir, clusterService: cluster, config: initial, initialConfig: *initial}
	assetPath := filepath.Join(assetsDir, "logo.png")
	localBytes := []byte("local image")
	if err := os.WriteFile(assetPath, localBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.handleWatchedConfigChange(context.Background(), []string{assetPath}); err != nil {
		t.Fatalf("sync watched asset to database: %v", err)
	}
	key := "assets.logo.png"
	record, found, err := clusterStore.GetConfigRecord(context.Background(), key)
	if err != nil || !found || record.Revision != 1 || record.Value == "" {
		t.Fatalf("asset row after watched edit = %+v, found=%t, err=%v", record, found, err)
	}
	var localRow struct {
		ContentType string `json:"content_type"`
		SHA256      string `json:"sha256"`
		Data        string `json:"data"`
	}
	if err := json.Unmarshal([]byte(record.Value), &localRow); err != nil {
		t.Fatal(err)
	}
	localDigest := sha256.Sum256(localBytes)
	if localRow.ContentType != "image/png" || localRow.SHA256 != hex.EncodeToString(localDigest[:]) {
		t.Fatalf("asset row metadata = %+v", localRow)
	}
	remoteBytes := []byte("newer cluster image")
	digest := sha256.Sum256(remoteBytes)
	remoteRow, err := json.Marshal(map[string]string{
		"content_type": "image/png", "sha256": hex.EncodeToString(digest[:]),
		"data": base64.StdEncoding.EncodeToString(remoteBytes),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := clusterStore.SetConfigValue(key, string(remoteRow), "node:node-b"); err != nil {
		t.Fatalf("write newer database asset: %v", err)
	}
	if err := s.syncClusterSharedSnapshot(context.Background(), true); err != nil {
		t.Fatalf("apply database asset snapshot: %v", err)
	}
	got, err := os.ReadFile(assetPath)
	if err != nil || !bytes.Equal(got, remoteBytes) {
		t.Fatalf("local asset after database sync = %q, err = %v", got, err)
	}
	if err := os.Remove(assetPath); err != nil {
		t.Fatalf("remove local asset: %v", err)
	}
	if err := s.handleWatchedConfigChange(context.Background(), []string{assetPath}); err != nil {
		t.Fatalf("sync watched asset deletion to database: %v", err)
	}
	deleted, found, err := clusterStore.GetConfigRecord(context.Background(), key)
	if err != nil || !found || deleted.Revision != 3 || deleted.Value != `{"deleted":true}` {
		t.Fatalf("asset tombstone after watched deletion = %+v, found=%t, err=%v", deleted, found, err)
	}
	if err := s.syncClusterSharedSnapshot(context.Background(), true); err != nil {
		t.Fatalf("apply database asset tombstone: %v", err)
	}
	if _, err := os.Lstat(assetPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("local asset after database tombstone has error %v, want not-exist", err)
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
		"server:\n  port: 8080\nlogging:\n  level: debug\n",
		"server:\n  port: 8080\nlogging:\n  level: debug\n  server_log:\n    file: application.log\n",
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
	if !bytes.Contains(data, []byte(`"event_code":"config.file_changed"`)) ||
		!bytes.Contains(data, []byte(`"changed_keys":["logging.level"]`)) ||
		!bytes.Contains(data, []byte(`"changed_keys":["logging.server_log.file"]`)) {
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
	if !bytes.Contains(data, []byte(`"event_code":"config.reload_rejected"`)) || !bytes.Contains(data, []byte(`"rejected_keys":["server.admin_path"]`)) {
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
	if err := config.SetSecretValue(configDir, "server.operator_token", "adm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); err != nil {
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

	if err := os.WriteFile(secretsPath, []byte("server:\n  operator_token: "+newToken+"\n"), 0600); err != nil {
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
	if err := os.WriteFile(path, []byte("server:\n  operator_token: invalid\n"), 0600); err != nil {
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
	if err := config.SetSecretValue(configDir, "server.operator_token", oldToken); err != nil {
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
	if err := config.SetSecretValue(configDir, "server.operator_token", newToken); err != nil {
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
