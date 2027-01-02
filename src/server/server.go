package server

import (
	"context"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/rs/cors"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/webappsgo/caslink/src/backup"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/geoip"
	"github.com/webappsgo/caslink/src/graphql"
	"github.com/webappsgo/caslink/src/logger"
	appmetrics "github.com/webappsgo/caslink/src/metrics"
	"github.com/webappsgo/caslink/src/mode"
	"github.com/webappsgo/caslink/src/notify"
	"github.com/webappsgo/caslink/src/paths"
	"github.com/webappsgo/caslink/src/scheduler"
	binarydist "github.com/webappsgo/caslink/src/server/binaries"
	"github.com/webappsgo/caslink/src/server/handler"
	"github.com/webappsgo/caslink/src/server/routecontract"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/acmedns"
	i2psvc "github.com/webappsgo/caslink/src/server/service/i2p"
	"github.com/webappsgo/caslink/src/server/service/securitykey"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/tmpl"
	appssl "github.com/webappsgo/caslink/src/ssl"
	"github.com/webappsgo/caslink/src/svcmgr"
	appswagger "github.com/webappsgo/caslink/src/swagger"
	apktor "github.com/webappsgo/caslink/src/tor"
)

type serverI2PChecker struct {
	manager   *i2psvc.Manager
	getConfig func() config.I2PConfig
}

// offlinePublicPage marks only cookie-free public information pages as safe
// for the service worker's offline navigation cache.
func offlinePublicPage(cfg *config.ServerConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Add("Vary", "Cookie, Accept-Language")
			cookiesAllowed := true
			for _, cookie := range r.Cookies() {
				switch cookie.Name {
				case "theme", "lang", "cookie_consent", "ccpa_opt_out", "csrf_token", buildStampCookieName:
				default:
					cookiesAllowed = false
				}
			}
			if r.Method == http.MethodGet && cookiesAllowed {
				variant := handler.OfflineVariant(cfg, r)
				w.Header().Set("X-Offline-Cache", "public")
				w.Header().Set("X-Offline-Variant", variant)
				r = handler.WithOfflineVariant(r, variant)
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Server) buildStamp() string {
	stamp := s.Version + "-" + s.CommitID
	if s.CommitID == "" {
		stamp = s.Version + "-" + s.BuildDate
	}
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '-'
	}, stamp)
}

func (c serverI2PChecker) IsRunning() bool {
	return c.manager != nil && c.manager.Status().State == i2psvc.StateRunning
}
func (c serverI2PChecker) RequestRestart(ctx context.Context) error {
	if c.manager == nil {
		return fmt.Errorf("I2P manager unavailable")
	}
	return c.manager.RequestRestart(ctx)
}
func i2pServiceConfig(cfg config.I2PConfig) i2psvc.Config {
	return i2psvc.NewConfig(cfg.Enabled, cfg.Binary, cfg.SAMAddress)
}

// Server represents the HTTP server
type Server struct {
	router                          chi.Router
	routeRegistry                   *routecontract.Registry
	server                          *http.Server
	restartRequested                chan struct{}
	restartOnce                     sync.Once
	updateRestart                   atomic.Bool
	restoreMaintenance              atomic.Bool
	restoreMu                       sync.Mutex
	pendingRestore                  func() error
	pendingRestoreName              string
	clusterRemoved                  atomic.Bool
	clusterJoinPending              atomic.Bool
	clusterHeartbeatOK              atomic.Bool
	webHeaders                      atomic.Pointer[config.WebHeadersConfig]
	adminHandler                    *handler.AdminHandler
	authService                     *service.AuthService
	clusterService                  *service.ClusterService
	config                          *config.ServerConfig
	initialConfig                   config.ServerConfig
	lastReloadConfig                *config.ServerConfig
	configReloadMu                  sync.Mutex
	notificationService             *service.NotificationService
	mode                            mode.Mode
	store                           *store.Store
	installationSecretMu            sync.RWMutex
	runtimeSecretRefreshMu          sync.Mutex
	installationSecret              []byte
	previousInstallationSecret      []byte
	previousInstallationSecretUntil time.Time
	credentialMu                    sync.RWMutex
	operatorTokenHash               []byte
	healthMu                        sync.RWMutex
	healthDegradedReasons           []string
	restartRequiredKeys             []string
	configWatcher                   *config.FileWatcher
	watcherCancel                   context.CancelFunc
	startupAdminToken               string
	startupSetupToken               string
	startupSetupNeeded              bool
	rootHealthAlias                 atomic.Bool
	adminPath                       string
	scheduler                       *scheduler.Scheduler
	webhookDispatcher               *notify.WebhookDispatcher
	emailService                    *service.EmailService
	pgpManager                      *securitykey.Manager
	webhookCancel                   context.CancelFunc
	clusterCancel                   context.CancelFunc
	clusterConfigSyncMu             sync.Mutex
	clusterConfigVersion            int64
	clusterConfigSyncedAt           time.Time
	webhookWG                       sync.WaitGroup
	renderer                        *tmpl.Renderer
	homePage                        http.HandlerFunc
	maintenancePages                *handler.PagesHandler
	healthAPI                       http.Handler
	metrics                         *appmetrics.Metrics
	metricsHandler                  http.Handler
	rateLimiter                     *RateLimiter
	log                             *logger.Logger
	cliBinaryHandler                *binarydist.DownloadHandler
	pidFile                         string            // path to PID file; empty = no PID file
	acmeManager                     *autocert.Manager // non-nil when LE HTTP-01 is active
	acmeChallengeMu                 sync.RWMutex
	acmeHTTPChallenges              map[string]string
	acmeTLSChallenges               map[string]*tls.Certificate
	domainService                   *service.DomainService // custom-domain resolver; serves DNS-01 certs at handshake
	totpService                     *service.TOTPService
	billingService                  *service.BillingService
	userDataService                 *service.UserDataService
	geoip                           *geoip.Service // non-nil when GeoIP is enabled
	blocklists                      *service.BlocklistManager
	allowlist                       *AllowlistLookup
	allowlistWarnings               sync.Map
	allowlistRefreshMu              sync.Mutex
	allowlistRefreshedAt            int64
	torManager                      *apktor.TorManager // non-nil when Tor binary was found at startup
	torHTTP                         *http.Server
	i2pManager                      *i2psvc.Manager
	i2pHTTP                         *http.Server
	configDir                       string // kept for TorManager (port not known until Start)
	dataDir                         string // kept for TorManager
	logDir                          string
	diskCerts                       sync.Map // host -> diskCertEntry: PART 15 disk-discovered cert memo
	serverSSLCertMu                 sync.Mutex

	trustedProxies             *config.TrustedProxyResolver // X-Forwarded-* trust gate
	maintenance                *maintenanceRuntime
	pendingMaintenanceRecovery *maintenanceRecoveryState

	// Request counters for health endpoint (AI.md PART 13 stats fields).
	// reqTotal is incremented on each request; activeConn is a live gauge.
	// reqWindow is a 1440-bucket ring (one per minute) for the 24h window.
	reqTotal   int64
	activeConn int64
	reqWindow  [1440]int64 // ring buffer: one slot per minute, 24 × 60 = 1440
	reqWinSlot int64       // minute-index of the last written slot (Unix minutes)
	startedAt  time.Time

	// Version information
	Version      string
	CommitID     string
	BuildDate    string
	OfficialSite string
}

func (s *Server) operatorHashSnapshot() []byte {
	s.credentialMu.RLock()
	defer s.credentialMu.RUnlock()
	return append([]byte(nil), s.operatorTokenHash...)
}

func (s *Server) installationSecretsSnapshot() ([]byte, []byte, time.Time) {
	s.installationSecretMu.RLock()
	defer s.installationSecretMu.RUnlock()
	return append([]byte(nil), s.installationSecret...), append([]byte(nil), s.previousInstallationSecret...), s.previousInstallationSecretUntil
}

func (s *Server) setInstallationSecrets(current, previous []byte, previousUntil time.Time) {
	s.installationSecretMu.Lock()
	s.installationSecret = append([]byte(nil), current...)
	s.previousInstallationSecret = append([]byte(nil), previous...)
	s.previousInstallationSecretUntil = previousUntil
	s.installationSecretMu.Unlock()
}

func (s *Server) setOperatorHash(hash []byte) {
	s.credentialMu.Lock()
	s.operatorTokenHash = append([]byte(nil), hash...)
	s.credentialMu.Unlock()
	if s.rateLimiter != nil {
		s.rateLimiter.SetOperatorHash(hash)
	}
}

func (s *Server) gateClusterRemoval() {
	s.clusterRemoved.Store(true)
	s.setInstallationSecrets(nil, nil, time.Time{})
	s.setOperatorHash(nil)
	s.config.Server.Security.SetRuntimeEncryptionKey("", 0)
}

func (s *Server) degradedReasonsSnapshot() []string {
	s.healthMu.RLock()
	degradedReasons := append([]string(nil), s.healthDegradedReasons...)
	s.healthMu.RUnlock()
	return degradedReasons
}

func (s *Server) setDegradedReasons(reasons ...string) {
	s.healthMu.Lock()
	s.healthDegradedReasons = append([]string(nil), reasons...)
	s.healthMu.Unlock()
}

func (s *Server) setRestartRequiredKeys(keys ...string) {
	unique := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		if strings.TrimSpace(key) != "" {
			unique[key] = struct{}{}
		}
	}
	s.healthMu.Lock()
	for _, key := range s.restartRequiredKeys {
		unique[key] = struct{}{}
	}
	s.restartRequiredKeys = make([]string, 0, len(unique))
	for key := range unique {
		s.restartRequiredKeys = append(s.restartRequiredKeys, key)
	}
	sort.Strings(s.restartRequiredKeys)
	s.healthMu.Unlock()
}

func (s *Server) replaceRestartRequiredKeys(keys []string) {
	unique := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		if strings.TrimSpace(key) != "" {
			unique[key] = struct{}{}
		}
	}
	updated := make([]string, 0, len(unique))
	for key := range unique {
		updated = append(updated, key)
	}
	sort.Strings(updated)
	s.healthMu.Lock()
	s.restartRequiredKeys = updated
	s.healthMu.Unlock()
}

func (s *Server) restartRequiredKeysSnapshot() []string {
	s.healthMu.RLock()
	defer s.healthMu.RUnlock()
	return append([]string(nil), s.restartRequiredKeys...)
}

func (s *Server) reloadOperatorSecret() error {
	if err := config.SecretsFileStatus(s.configDir); err != nil {
		s.setDegradedReasons("secrets_unreadable")
		return err
	}
	token, generated, err := config.EnsureOperatorToken(s.configDir)
	if err != nil {
		s.setDegradedReasons("secrets_unreadable")
		return err
	}
	if !config.ValidOperatorToken(token) {
		s.setOperatorHash(nil)
		s.setDegradedReasons("server_token_invalid")
		return nil
	}
	digest := sha256.Sum256([]byte(token))
	previous := s.operatorHashSnapshot()
	if len(previous) == len(digest) && subtle.ConstantTimeCompare(previous, digest[:]) != 1 && s.store != nil {
		revokeCtx, revokeCancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, err := s.store.ServerDB.ExecContext(revokeCtx, `DELETE FROM admin_sessions WHERE auth_method='server_token'`)
		revokeCancel()
		if err != nil {
			return fmt.Errorf("revoke sessions authenticated with the previous operator token: %w", err)
		}
	}
	s.setOperatorHash(digest[:])
	s.setDegradedReasons()
	if generated && s.log != nil {
		s.log.Audit(logger.AuditEvent{Event: "config.secret_generated", Actor: logger.AuditActor{Type: "system"}, Target: &logger.AuditTarget{Type: "config", ID: "server.operator_token"}, Result: "success"})
	}
	return nil
}

func (s *Server) handleWatchedConfigChange(ctx context.Context, changed []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.configReloadMu.Lock()
	defer s.configReloadMu.Unlock()
	secretsPath := filepath.Join(s.configDir, "secrets.yml")
	configPath := filepath.Join(s.configDir, "server.yml")
	configChanged := false
	secretsChanged := false
	assetChanges := make([]string, 0, len(changed))
	assetsRoot := filepath.Join(s.dataDir, "assets")
	if resolved, err := filepath.EvalSymlinks(assetsRoot); err == nil {
		assetsRoot = resolved
	}
	for _, path := range changed {
		if relative, err := filepath.Rel(assetsRoot, path); err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			assetChanges = append(assetChanges, filepath.ToSlash(relative))
		}
		if path == secretsPath {
			configChanged = true
			secretsChanged = true
		}
		serverDropIns := filepath.Join(s.configDir, "server.d")
		if path == configPath || path == serverDropIns || filepath.Dir(path) == serverDropIns {
			configChanged = true
		}
	}
	if len(assetChanges) > 0 && s.store != nil && s.store.ClusterEnabled() {
		if err := s.syncWatchedClusterAssets(ctx, assetChanges); err != nil {
			return err
		}
	}
	if !configChanged {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := config.ValidateReloadSources(s.configDir); err != nil {
		s.auditConfigReloadRejected(changed, nil, err)
		return fmt.Errorf("validate reload sources: %w", err)
	}
	if secretsChanged {
		if err := config.SecretsFileStatus(s.configDir); err != nil {
			s.setDegradedReasons("secrets_unreadable")
			s.auditConfigReloadRejected(changed, nil, err)
			return err
		}
	}
	updated, err := config.LoadServerConfigForReload(s.configDir)
	if err != nil {
		s.auditConfigReloadRejected(changed, nil, err)
		return fmt.Errorf("reload configuration: %w", err)
	}
	updated.Paths = config.ResolveServerPathsForReload(s.configDir, s.initialConfig.Paths)
	previous := &s.initialConfig
	if s.lastReloadConfig != nil {
		previous = s.lastReloadConfig
	}
	changedKeys := changedConfigKeys(previous, updated)
	if unapplied := unappliedReloadConfigKeys(&s.initialConfig, updated); len(unapplied) > 0 {
		err := fmt.Errorf("configuration reload includes settings without a live reload handler: %s", strings.Join(unapplied, ", "))
		s.auditConfigReloadRejected(changed, unapplied, err)
		return err
	}
	if err := s.applyReloadableSettings(updated); err != nil {
		return fmt.Errorf("apply reloadable configuration: %w", err)
	}
	if secretsChanged {
		if err := s.reloadOperatorSecret(); err != nil {
			s.auditConfigReloadRejected(changed, nil, err)
			return err
		}
	}
	s.replaceRestartRequiredKeys(restartRequiredConfigChanges(&s.initialConfig, updated))
	s.lastReloadConfig = updated
	if s.log != nil {
		s.log.Audit(logger.AuditEvent{
			Event: "config.file_changed", Actor: logger.AuditActor{Type: "system"},
			Source: "config_file", Details: map[string]any{"changed_keys": changedKeys}, Result: "ok",
		})
	}
	return nil
}

func (s *Server) syncClusterSharedSnapshot(ctx context.Context, force bool) error {
	if s == nil || s.store == nil || !s.store.ClusterEnabled() {
		return nil
	}
	s.clusterConfigSyncMu.Lock()
	defer s.clusterConfigSyncMu.Unlock()
	version, err := s.store.GetClusterSecretVersion(ctx)
	if err != nil {
		return fmt.Errorf("read cluster configuration version: %w", err)
	}
	if !force && version == s.clusterConfigVersion && time.Since(s.clusterConfigSyncedAt) < 5*time.Minute {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	records, err := s.store.ListConfigRecords(ctx)
	if err != nil {
		return fmt.Errorf("read cluster configuration snapshot: %w", err)
	}
	if len(records) == 0 {
		s.clusterConfigVersion = version
		s.clusterConfigSyncedAt = time.Now()
		return nil
	}
	values := make(map[string]string, len(records))
	for _, record := range records {
		values[record.Key] = record.Value
	}
	if err := config.WriteClusterSharedConfig(s.configDir, values); err != nil {
		return fmt.Errorf("write cluster configuration snapshot: %w", err)
	}
	if err := config.ApplyClusterSharedAssets(s.dataDir, values); err != nil {
		return fmt.Errorf("write cluster asset snapshot: %w", err)
	}
	if err := s.handleWatchedConfigChange(ctx, []string{filepath.Join(s.configDir, "server.d", "cluster.yml")}); err != nil {
		return fmt.Errorf("reload cluster configuration snapshot: %w", err)
	}
	s.clusterConfigVersion = version
	s.clusterConfigSyncedAt = time.Now()
	return nil
}

func (s *Server) syncWatchedClusterAssets(ctx context.Context, names []string) error {
	if s.clusterService == nil {
		return fmt.Errorf("cluster identity is unavailable for asset synchronization")
	}
	writer := "node:" + s.clusterService.LocalIdentity().ID
	if writer == "node:" {
		return fmt.Errorf("cluster identity is unavailable for asset synchronization")
	}
	assetsDir := filepath.Join(s.dataDir, "assets")
	if resolved, err := filepath.EvalSymlinks(assetsDir); err == nil {
		assetsDir = resolved
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		assetPath, err := config.SafeAssetPath(assetsDir, name)
		if err != nil {
			return err
		}
		var value string
		content, readErr := os.ReadFile(assetPath)
		if readErr == nil {
			if len(content) > 256<<10 {
				return fmt.Errorf("cluster asset %q exceeds the 256 KiB limit", name)
			}
			contentType := map[string]string{".png": "image/png", ".jpg": "image/jpeg", ".webp": "image/webp", ".ico": "image/x-icon", ".svg": "image/svg+xml"}[strings.ToLower(filepath.Ext(name))]
			if contentType == "" {
				return fmt.Errorf("cluster asset %q has an unsupported file type", name)
			}
			row := struct {
				ContentType string `json:"content_type"`
				SHA256      string `json:"sha256"`
				Data        string `json:"data"`
			}{ContentType: contentType, SHA256: fmt.Sprintf("%x", sha256.Sum256(content)), Data: base64.StdEncoding.EncodeToString(content)}
			encoded, err := json.Marshal(row)
			if err != nil {
				return fmt.Errorf("encode cluster asset row: %w", err)
			}
			value = string(encoded)
		} else if errors.Is(readErr, os.ErrNotExist) {
			value = `{"deleted":true}`
		} else {
			return fmt.Errorf("read cluster asset %q: %w", name, readErr)
		}
		key := "assets." + name
		if _, err := config.BuildClusterSharedFiles(map[string]string{key: value}); err != nil {
			return fmt.Errorf("validate cluster asset %q: %w", name, err)
		}
		record, found, err := s.store.GetConfigRecord(ctx, key)
		if err != nil {
			return fmt.Errorf("read cluster asset revision: %w", err)
		}
		if found && record.Value == value {
			continue
		}
		var revision *int64
		if found {
			revision = &record.Revision
		}
		if err := s.store.CompareAndSwapConfigValue(ctx, key, value, writer, revision); err != nil {
			if !errors.Is(err, store.ErrConfigRevisionConflict) {
				return fmt.Errorf("write cluster asset row: %w", err)
			}
			latest, exists, readErr := s.store.GetConfigRecord(ctx, key)
			if readErr != nil {
				return fmt.Errorf("read cluster asset after conflict: %w", readErr)
			}
			if !exists {
				return fmt.Errorf("cluster asset row disappeared during synchronization")
			}
			if err := config.ApplyClusterSharedAssets(s.dataDir, map[string]string{key: latest.Value}); err != nil {
				return fmt.Errorf("apply newer cluster asset after conflict: %w", err)
			}
		}
	}
	return nil
}

func (s *Server) auditConfigReloadRejected(changed, rejectedKeys []string, cause error) {
	if s.log == nil {
		return
	}
	files := append([]string(nil), changed...)
	sort.Strings(files)
	details := map[string]any{"rejected_keys": append([]string{}, rejectedKeys...)}
	if cause != nil {
		if line, column := configErrorLocation(cause); line > 0 {
			details["line"] = line
			if column > 0 {
				details["column"] = column
			}
		}
	}
	for _, file := range files {
		clean := filepath.Clean(file)
		if clean == filepath.Join(s.configDir, "server.yml") || clean == filepath.Join(s.configDir, "secrets.yml") ||
			strings.HasPrefix(clean, filepath.Join(s.configDir, "server.d")+string(os.PathSeparator)) {
			details["file"] = clean
			break
		}
	}
	if _, exists := details["file"]; !exists && len(files) > 0 {
		details["file"] = files[0]
	}
	s.log.Audit(logger.AuditEvent{
		Event: "config.reload_rejected", Actor: logger.AuditActor{Type: "system"},
		Source: "config_file", Details: details, Result: "failure",
	})
}

func configErrorLocation(err error) (int, int) {
	if err == nil {
		return 0, 0
	}
	message := err.Error()
	line := 0
	column := 0
	for _, marker := range []string{"line ", "column "} {
		index := strings.Index(message, marker)
		if index < 0 {
			continue
		}
		value := message[index+len(marker):]
		end := strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' })
		if end >= 0 {
			value = value[:end]
		}
		parsed, parseErr := strconv.Atoi(value)
		if parseErr != nil {
			continue
		}
		if marker == "line " {
			line = parsed
		} else {
			column = parsed
		}
	}
	return line, column
}

func (s *Server) newAuthService() *service.AuthService {
	authService := service.NewAuthService(s.store)
	authService.SetReservedUsernames(s.config.Server.Users.ReservedNames)
	allowlist := s.config.Security.Allowlist
	if len(allowlist) == 0 {
		allowlist = s.config.Server.Security.Allowlist
	}
	authService.SetAllowlist(allowlist)
	authService.SetAllowlistLookup(func(address netip.Addr) bool {
		return s.allowlist != nil && s.allowlist.Contains(address)
	})
	authService.SetDefaultUserRoleID(s.config.Server.Users.Roles.Default)
	session := s.config.Server.Session
	authService.SetSessionPolicy(service.SessionPolicy{
		AdminCookieName:  session.Admin.CookieName,
		UserCookieName:   session.User.CookieName,
		AdminMaxAge:      time.Duration(session.Admin.MaxAge) * time.Second,
		UserMaxAge:       time.Duration(session.User.MaxAge) * time.Second,
		AdminIdleTimeout: time.Duration(session.Admin.IdleTimeout) * time.Second,
		UserIdleTimeout:  time.Duration(session.User.IdleTimeout) * time.Second,
		ExtendOnActivity: session.ExtendOnActivity,
	})
	authService.SetPasswordPolicy(config.EffectivePasswordPolicy(s.config.Server.Security.Password, s.config.Server.Compliance))
	s.authService = authService
	if value, ok, err := s.store.GetConfigValue("session.timeout"); err == nil && ok {
		if timeout, parseErr := config.ParseSessionTimeoutDuration(value); parseErr == nil {
			authService.SetSessionIdleTimeout(timeout)
		} else {
			log.Printf("[server] WARN ignoring invalid persisted session.timeout")
		}
	}
	return authService
}

// ConsumeStartupDisclosure returns the first-run setup token once and clears
// the in-memory plaintext copy immediately.
func (s *Server) ConsumeStartupDisclosure() (adminToken, setupToken string, setupNeeded bool) {
	adminToken = s.startupAdminToken
	s.startupAdminToken = ""
	setupToken = s.startupSetupToken
	s.startupSetupToken = ""
	setupNeeded = s.startupSetupNeeded
	s.startupSetupNeeded = false
	return adminToken, setupToken, setupNeeded
}

func startupOperatorToken(generated bool, token string) string {
	if !generated {
		return ""
	}
	return token
}

// StartupOverlayURLs returns overlay addresses that are already available.
func (s *Server) StartupOverlayURLs() (onionURL, i2pURL string) {
	if s == nil {
		return "", ""
	}
	if s.torManager != nil && s.torManager.IsRunning() {
		if address := s.torManager.OnionAddress(); address != "" {
			onionURL = "http://" + address
		}
	}
	if s.i2pManager != nil {
		status := s.i2pManager.Status()
		if status.State == i2psvc.StateRunning && status.EepsiteAddress != "" {
			i2pURL = "http://" + status.EepsiteAddress
		}
	}
	return onionURL, i2pURL
}

// InMaintenanceMode reports whether startup is serving only maintenance and
// health routes while it retries database initialization.
func (s *Server) InMaintenanceMode() bool { return s != nil && s.maintenance != nil }

// diskCertCacheTTL bounds how long a disk-discovered certificate (or a
// negative "none found" result) is memoised before the PART 15 lookup order is
// re-probed. Short enough that a freshly certbot-renewed or admin-installed
// cert is picked up promptly, long enough to avoid a stat storm per handshake.
const diskCertCacheTTL = 5 * time.Minute

// diskCertEntry memoises the result of a PART 15 disk certificate lookup for a
// host. A nil cert means "no valid cert on disk" (negative cache).
type diskCertEntry struct {
	cert     *tls.Certificate
	loadedAt time.Time
}

// diskCertFor returns a certificate discovered on disk for host using the
// AI.md PART 15 lookup order (certbot live dirs → app-managed → user local),
// or nil when none is found (so the caller falls through to autocert to request
// a new one). Results are memoised for diskCertCacheTTL. A cached certificate
// nearing expiry is re-discovered so a renewed file on disk is honoured.
func (s *Server) diskCertFor(host string) *tls.Certificate {
	if host == "" {
		return nil
	}
	now := time.Now()
	if v, ok := s.diskCerts.Load(host); ok {
		if e, ok := v.(diskCertEntry); ok && now.Sub(e.loadedAt) < diskCertCacheTTL {
			// Drop a cached cert once it is within the 30-day renewal window so
			// a renewed on-disk file is re-read before the cache TTL lapses.
			if e.cert == nil || e.cert.Leaf == nil || e.cert.Leaf.NotAfter.After(now.Add(30*24*time.Hour)) {
				return e.cert
			}
		}
	}
	var cert *tls.Certificate
	if dc, ok := appssl.DiscoverCertificate(host, s.configDir); ok {
		cert = dc.Certificate
		log.Printf("tls: using %s certificate for %q from %s", dc.Source, host, dc.CertPath)
	}
	if cert == nil {
		cert = s.wildcardDNSCertificate(host)
	}
	s.diskCerts.Store(host, diskCertEntry{cert: cert, loadedAt: now})
	return cert
}

func (s *Server) requireHTTPSCertificate(port int, listeners ServerListeners) error {
	if s == nil || s.config == nil || s.config.Server.SSL.LetsEncrypt.Enabled {
		return nil
	}
	httpsActive := s.config.Server.SSL.Enabled || port == 443 || s.config.Server.HTTPSPort > 0 || listeners.HTTPS != nil
	if !httpsActive {
		return nil
	}
	hosts := append([]string(nil), s.config.Server.SSL.LetsEncrypt.Domains...)
	if len(hosts) == 0 {
		hosts = append(hosts, s.config.Server.Domains...)
	}
	if len(hosts) == 0 {
		if host := config.StartupFQDN(nil, s.config.Server.Mode); host != "" {
			hosts = []string{host}
		}
	}
	if len(hosts) == 0 {
		return errors.New("HTTPS listener cannot start: no certificate hostname is configured and Let's Encrypt is disabled")
	}
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		if s.diskCertFor(host) != nil {
			continue
		}
		return fmt.Errorf("HTTPS listener cannot start: no valid certificate for %q; paths checked: %s", host, strings.Join(appssl.CertificateLookupPaths(host, s.configDir), ", "))
	}
	return nil
}

func (s *Server) wildcardDNSCertificate(host string) *tls.Certificate {
	domains := s.config.Server.SSL.LetsEncrypt.Domains
	if len(domains) == 0 {
		domains = s.config.Server.Domains
	}
	for _, domain := range domains {
		domain = strings.TrimSpace(strings.ToLower(domain))
		if !strings.HasPrefix(domain, "*.") || !serverCertificateHostAllowed(host, []string{domain}) {
			continue
		}
		base := strings.TrimPrefix(domain, "*.")
		dir := filepath.Join(s.configDir, "ssl", "letsencrypt", base)
		cert, err := appssl.LoadCertificatePair(filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"))
		if err != nil {
			continue
		}
		if cert.Leaf == nil && len(cert.Certificate) > 0 {
			cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
		}
		if err == nil && cert.Leaf != nil && cert.Leaf.VerifyHostname(host) == nil && cert.Leaf.NotAfter.After(time.Now()) {
			return &cert
		}
	}
	return nil
}

// New creates a new server instance
func New(cfg *config.ServerConfig, appMode mode.Mode, dataDir, logDir, pidFile string, appLogger *logger.Logger, version, commitID, buildDate, officialSite string, configDir, backupDir string) (*Server, error) {
	if cfg == nil {
		return nil, errors.New("server configuration is required")
	}
	cfg.Server.Security.InitializeRuntimeEncryptionKey()
	if appLogger != nil {
		audit := cfg.Logs.Audit
		appLogger.ConfigureAudit(logger.AuditConfig{
			Enabled: audit.Enabled, Format: audit.Format, ProductVersion: version, PCIEnabled: cfg.Server.Compliance.PCIDSS, Compliance: cfg.Server.Compliance, Events: audit.Events, MaskUsernames: audit.MaskUsernames,
			IncludeUserAgent: audit.IncludeUserAgent, Rotate: audit.Rotate, Keep: audit.Keep, Compress: audit.AuditCompression(cfg.Logs.Compress),
		})
	}
	config.ConfigureURLDetection(cfg.Server.URLDetection, cfg.Server.Domains...)
	build := func() (*Server, error) {
		return newFullServer(cfg, appMode, dataDir, logDir, pidFile, appLogger, version, commitID, buildDate, officialSite, configDir, backupDir)
	}
	s, err := build()
	if err == nil {
		state, stateErr := readMaintenanceRecoveryState(dataDir)
		if stateErr != nil {
			log.Printf("maintenance recovery state could not be read: %v", stateErr)
		} else {
			s.pendingMaintenanceRecovery = state
		}
		return s, nil
	}
	var databaseErr *databaseStartupError
	if !errors.As(err, &databaseErr) {
		return nil, err
	}
	log.Printf("[server] database startup failed during %s; entering maintenance mode", databaseErr.operation)
	return newMaintenanceServer(cfg, appMode, dataDir, logDir, pidFile, appLogger, version, commitID, buildDate, officialSite, configDir, build), nil
}

func newFullServer(cfg *config.ServerConfig, appMode mode.Mode, dataDir, logDir, pidFile string, appLogger *logger.Logger, version, commitID, buildDate, officialSite string, configDir, backupDir string) (*Server, error) {
	cfg.Server.Security.InitializeRuntimeEncryptionKey()
	secretsStatusErr := config.SecretsFileStatus(configDir)
	secretsReadable := secretsStatusErr == nil
	if !secretsReadable {
		log.Printf("ERROR secrets.yml unreadable: %v", secretsStatusErr)
	}
	if configDir != "" && secretsReadable {
		captchaSecret, found, err := config.GetSecretValue(configDir, "page.contact.captcha_secret_key")
		if err != nil {
			return nil, fmt.Errorf("load contact captcha secret: %w", err)
		}
		if found {
			cfg.Server.Pages.Contact.CaptchaSecretKey = captchaSecret
		}
	}
	// Open database and cache from the persisted runtime configuration. Cluster
	// mode requires both a remote database and a shared Valkey/Redis cache.
	db, err := store.OpenStoreWithResetCheck(cfg.Server.Database, cfg.Server.Cache, configDir, dataDir, backupDir)
	if err != nil {
		return nil, databaseStartupFailure("failed to open database", err)
	}
	db.SetAuditLogger(appLogger)
	if db.ClusterEnabled() && !db.Degraded() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		nodeID := strings.TrimSpace(cfg.Server.Cluster.NodeID)
		if nodeID == "" {
			nodeID = service.ClusterNodeID()
		}
		sharedValues, seedConfigErr := config.ClusterSharedConfigValues(cfg)
		if seedConfigErr == nil {
			_, seedConfigErr = db.SeedClusterConfigIfEmpty(ctx, sharedValues, "node:"+nodeID)
		}
		if seedConfigErr != nil {
			cancel()
			_ = db.Close()
			return nil, databaseStartupFailure("initialize shared configuration", seedConfigErr)
		}
		records, snapshotErr := db.ListConfigRecords(ctx)
		cancel()
		if snapshotErr != nil {
			_ = db.Close()
			return nil, databaseStartupFailure("read shared configuration", snapshotErr)
		}
		if len(records) > 0 {
			values := make(map[string]string, len(records))
			for _, record := range records {
				values[record.Key] = record.Value
			}
			if configDir == "" || dataDir == "" {
				_ = db.Close()
				return nil, errors.New("cluster configuration and data directories are required")
			}
			if err := config.WriteClusterSharedConfig(configDir, values); err != nil {
				_ = db.Close()
				return nil, databaseStartupFailure("write shared configuration", err)
			}
			if err := config.ApplyClusterSharedAssets(dataDir, values); err != nil {
				_ = db.Close()
				return nil, databaseStartupFailure("write shared assets", err)
			}
			updated, err := config.LoadServerConfigForReload(configDir)
			if err != nil {
				_ = db.Close()
				return nil, databaseStartupFailure("load shared configuration", err)
			}
			updated.Paths = config.ResolveServerPathsForReload(configDir, cfg.Paths)
			*cfg = *updated
		}
	}
	originCtx, originCancel := context.WithTimeout(context.Background(), 2*time.Second)
	proxyHost, proxyScheme, originErr := db.LatestLearnedOriginScheme(originCtx)
	originCancel()
	if originErr != nil {
		log.Printf("[url detection] could not restore trusted proxy scheme")
	}
	config.ConfigureLearnedOriginScheme(proxyHost, proxyScheme, func(host, scheme string, observedAt time.Time) error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return db.SaveLearnedOriginScheme(ctx, host, scheme, observedAt)
	})
	if secretsReadable {
		if err := initializeClusterAPIKey(db, configDir, "Caslink"); err != nil {
			_ = db.Close()
			return nil, databaseStartupFailure("initialize cluster API key state", err)
		}
	}
	installationSecret, err := db.EnsureInstallationSecret()
	if err != nil {
		_ = db.Close()
		return nil, databaseStartupFailure("load installation secret", err)
	}
	previousInstallationSecret, previousInstallationSecretUntil, err := db.InstallationSecretGrace(context.Background(), time.Now().UTC())
	if err != nil {
		_ = db.Close()
		return nil, databaseStartupFailure("load previous installation secret", err)
	}
	rotationCluster := service.NewClusterService(db)
	rotationCluster.SetConfigDir(configDir)
	if err := startMixedModeReplication(cfg, db, dataDir, version, rotationCluster); err != nil {
		_ = db.Close()
		return nil, databaseStartupFailure("initialize Mixed Mode replication", err)
	}
	if _, err := db.RotateCSRFTokenSecretIfDue(context.Background(), time.Now().UTC(), 180*24*time.Hour, time.Hour); err != nil {
		_ = db.Close()
		return nil, databaseStartupFailure("rotate expired CSRF token secret", err)
	}
	if secretsReadable {
		currentEncryptionKey, keyErr := appcrypto.DecodeKey(cfg.Server.Security.RuntimeEncryptionKey())
		if keyErr != nil {
			_ = db.Close()
			return nil, fmt.Errorf("load encryption key for pending rotation recovery: %w", keyErr)
		}
		rotationService, serviceErr := service.NewRootSecretRotationService(db, configDir, currentEncryptionKey, rotationCluster.CheckSecretRotationHealth)
		if serviceErr != nil {
			_ = db.Close()
			return nil, fmt.Errorf("initialize root-secret rotation recovery: %w", serviceErr)
		}
		recoveryExports := service.NewUserDataService(db)
		if dataDir != "" {
			recoveryExports.ConfigureExportStorage(filepath.Join(dataDir, "privacy", "exports"), currentEncryptionKey)
		}
		rotationService.SetEncryptionKeyChangeHook(func(ctx context.Context, previous, next []byte, version int) error {
			return recoveryExports.ReencryptExports(ctx, previous, next)
		})
		if recoverErr := rotationService.RecoverPending(context.Background()); recoverErr != nil {
			_ = db.Close()
			return nil, fmt.Errorf("recover pending root-secret rotation: %w", recoverErr)
		}
		if encodedKey, found, secretErr := config.GetSecretValue(configDir, "security.encryption_key"); secretErr != nil {
			_ = db.Close()
			return nil, fmt.Errorf("reload encryption key after rotation recovery: %w", secretErr)
		} else if !found {
			_ = db.Close()
			return nil, errors.New("encryption key is missing after rotation recovery")
		} else {
			cfg.Server.Security.SetRuntimeEncryptionKey(encodedKey, cfg.Server.Security.RuntimeEncryptionKeyVersion())
		}
		if rawVersion, found, secretErr := config.GetSecretValue(configDir, "security.encryption_key_version"); secretErr != nil {
			_ = db.Close()
			return nil, fmt.Errorf("reload encryption key version after rotation recovery: %w", secretErr)
		} else if found {
			version, parseErr := strconv.Atoi(rawVersion)
			if parseErr != nil || version < 1 {
				_ = db.Close()
				return nil, fmt.Errorf("invalid encryption key version after rotation recovery")
			}
			cfg.Server.Security.SetRuntimeEncryptionKey(cfg.Server.Security.RuntimeEncryptionKey(), version)
		}
		if rotatedAt, found, secretErr := config.GetSecretValue(configDir, "security.encryption_key_rotated_at"); secretErr != nil {
			_ = db.Close()
			return nil, fmt.Errorf("reload encryption key rotation time after recovery: %w", secretErr)
		} else if found {
			cfg.Server.Security.EncryptionKeyRotatedAt = rotatedAt
		}
		installationSecret, err = db.EnsureInstallationSecret()
		if err != nil {
			_ = db.Close()
			return nil, databaseStartupFailure("reload installation secret after rotation recovery", err)
		}
		previousInstallationSecret, previousInstallationSecretUntil, err = db.InstallationSecretGrace(context.Background(), time.Now().UTC())
		if err != nil {
			_ = db.Close()
			return nil, databaseStartupFailure("reload previous installation secret after rotation recovery", err)
		}
	}
	var operatorToken string
	var operatorTokenGenerated bool
	if secretsReadable {
		operatorToken, operatorTokenGenerated, err = config.EnsureOperatorToken(configDir)
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("initialize operator token: %w", err)
		}
	}
	if operatorTokenGenerated && appLogger != nil {
		appLogger.Audit(logger.AuditEvent{Event: "config.secret_generated", Actor: logger.AuditActor{Type: "system"}, Target: &logger.AuditTarget{Type: "config", ID: "server.operator_token"}, Result: "success"})
	}
	setupNeeded, err := service.NewAuthService(db).NeedsSetup(context.Background())
	if err != nil {
		_ = db.Close()
		return nil, databaseStartupFailure("check initial setup", err)
	}
	var setupToken string
	if secretsReadable {
		if db.ClusterEnabled() && !db.Degraded() && !setupNeeded {
			setupToken = ""
		} else {
			setupToken, err = config.EnsureSetupToken(configDir, setupNeeded)
			if err != nil {
				_ = db.Close()
				return nil, fmt.Errorf("initialize setup token: %w", err)
			}
		}
	}
	operatorTokenValid := config.ValidOperatorToken(operatorToken)
	var operatorHash []byte
	if operatorTokenValid {
		digest := sha256.Sum256([]byte(operatorToken))
		operatorHash = append(operatorHash, digest[:]...)
	} else if secretsReadable {
		log.Printf("ERROR server.operator_token is invalid; operator authentication is disabled")
	}
	healthDegradedReasons := make([]string, 0, 5)
	if !secretsReadable {
		healthDegradedReasons = append(healthDegradedReasons, "secrets_unreadable")
	} else if !operatorTokenValid {
		healthDegradedReasons = append(healthDegradedReasons, "server_token_invalid")
	}
	webhookDispatcher, err := notify.NewWebhookDispatcherWithSecretState(db.ServerDB, cfg, configDir, version, secretsReadable)
	if err != nil {
		_ = db.Close()
		return nil, databaseStartupFailure("initialize webhook delivery", err)
	}
	var pgpManager *securitykey.Manager
	var keyserverPublisher *securitykey.KeyserverPublisher
	var publisherErr error
	if configDir != "" {
		keyserverPublisher, publisherErr = securitykey.NewKeyserverPublisher(configDir, cfg.Web.Security.Keyservers)
		if publisherErr != nil {
			_ = db.Close()
			return nil, fmt.Errorf("initialize security keyserver publisher: %w", publisherErr)
		}
		pgpManager, err = securitykey.NewManager(configDir, installationSecret, keyserverPublisher)
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("initialize security PGP manager: %w", err)
		}
		meta, found, metaErr := db.GetSecurityPGPMetadata(context.Background())
		if metaErr != nil {
			_ = db.Close()
			return nil, databaseStartupFailure("load security PGP metadata", metaErr)
		}
		fingerprint := ""
		if found {
			fingerprint = meta.Fingerprint
		}
		if err := pgpManager.RecoverStagedRotation(fingerprint); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("recover staged security PGP key rotation: %w", err)
		}
		current, hasKey, currentErr := pgpManager.CurrentMetadata()
		if currentErr != nil {
			_ = db.Close()
			return nil, fmt.Errorf("inspect active security PGP key: %w", currentErr)
		}
		if hasKey && !found {
			if err := db.SaveSecurityPGPMetadata(context.Background(), store.SecurityPGPMetadata{Fingerprint: current.Fingerprint, CreatedAt: current.CreatedAt, ExpiresAt: current.ExpiresAt, KeyserversPublished: "[]"}); err != nil {
				_ = db.Close()
				return nil, databaseStartupFailure("restore security PGP metadata", err)
			}
			meta, found = store.SecurityPGPMetadata{Fingerprint: current.Fingerprint, CreatedAt: current.CreatedAt, ExpiresAt: current.ExpiresAt}, true
		}
		if hasKey && found && !meta.Revoked && !strings.EqualFold(meta.Fingerprint, current.Fingerprint) {
			_ = db.Close()
			return nil, fmt.Errorf("active security PGP key does not match its database fingerprint")
		}
		if hasKey {
			if publicKey, publicErr := pgpManager.PublicKey(); publicErr == nil {
				_ = keyserverPublisher.Publish(context.Background(), current.Fingerprint, string(publicKey))
			}
			if published, marshalErr := json.Marshal(keyserverPublisher.Publications(current.Fingerprint)); marshalErr == nil && string(published) != meta.KeyserversPublished {
				meta.KeyserversPublished = string(published)
				_ = db.SaveSecurityPGPMetadata(context.Background(), meta)
			}
		}
	}

	// GeoIP is always active. An unavailable database degrades lookup and
	// country policy only; it never prevents the server from starting.
	geoSvc, geoErr := geoip.New(cfg.Server.GeoIP, dataDir)
	if geoErr != nil {
		log.Printf("[server] geoip init unavailable: %v", geoErr)
	}

	cfg.Server.Scheduler.UpdateBuildEpoch = cfg.BuildEpoch
	sched := scheduler.New(db, logDir, configDir, dataDir, backupDir, version, geoSvc, cfg.Server.Security, cfg.Server.Compliance.IsEnabled(), cfg.Server.Backup.Retention, cfg.Server.Scheduler, cfg.Logs.Audit.Filename)
	sched.SetBackupTempDir(cfg.Paths.TemporaryDirectory())
	sched.SetBackupPrimaryDefault(cfg.Paths.BackupSource == "default")
	sched.SetDiskLowConfig(cfg.Notify.DiskLow)
	sched.SetDatabaseErrorConfig(cfg.Notify.DatabaseError)
	sched.SetDatabaseErrorRedactions(logger.ConfiguredSecretValues(cfg))
	if db.HasMirror() {
		sched.SetDatabaseMirrorSync(config.DatabaseMirrorSyncInterval.String(), db.SyncMirror)
	}
	sched.SetNodeID(cfg.Server.Cluster.NodeID)
	sched.SetLogRotationConfig(cfg.Logs)
	sched.SetDataConfig(cfg.Data)
	pruneAfter, _ := config.ParseClusterPruneAfter(cfg.Server.Cluster.PruneAfter)
	sched.SetClusterPruneAfter(pruneAfter)
	if appLogger != nil {
		sched.SetLogger(appLogger.Scheduler)
		sched.SetUpdateFailureAudit(func(version, failureStage, reason string) error {
			if !safeUpdateFailureField(version, 64) || !safeUpdateFailureField(failureStage, 64) || !safeUpdateFailureField(reason, 256) {
				return errors.New("update failure details are invalid")
			}
			details, err := json.Marshal(map[string]string{
				"version": version, "failure_stage": failureStage, "reason": reason,
			})
			if err != nil {
				return fmt.Errorf("encode update failure details: %w", err)
			}
			_, err = appLogger.AppendAudit(logger.AuditEvent{
				Event: "update.failed", Actor: logger.AuditActor{Type: "system"},
				Target: &logger.AuditTarget{Type: "server", ID: "update"}, Details: json.RawMessage(details), Result: "failure",
			})
			return err
		})
	}
	sched.SetBackupDiskThreshold(cfg.Server.Maintenance.Cleanup.DiskThreshold)
	if appLogger != nil {
		sched.SetAuditLogRotator(appLogger.RotateAudit)
	}
	sched.SetWebhookDispatcher(webhookDispatcher)
	if keyserverPublisher != nil {
		sched.SetKeyserverPublisher(keyserverPublisher)
	}

	renderer, err := tmpl.New()
	if err != nil {
		return nil, fmt.Errorf("failed to initialize template renderer: %w", err)
	}
	renderer.SetDatabaseDegradedCheck(db.Degraded, store.DatabaseDegradedMessage())

	// Initialize the metrics services with a shared registry and independent
	// credentials persisted in secrets.yml.
	metricsOptions := appmetrics.Options{
		AllowUnauthenticated: cfg.Server.Metrics.Auth.AllowUnauthenticated,
		DurationBuckets:      cfg.Server.Metrics.DurationBuckets,
		SizeBuckets:          cfg.Server.Metrics.SizeBuckets,
		DatabaseStats: func() appmetrics.DatabaseStats {
			serverStats, usersStats := db.ServerDB.Stats(), db.UsersDB.Stats()
			return appmetrics.DatabaseStats{OpenConnections: serverStats.OpenConnections + usersStats.OpenConnections, InUse: serverStats.InUse + usersStats.InUse}
		},
		SyslogDroppedEvents: func() float64 {
			if appLogger == nil {
				return 0
			}
			return float64(appLogger.RemoteLogDroppedEvents())
		},
		LokiStatus: func() map[string]any {
			if appLogger == nil {
				var sink *appmetrics.LokiSink
				return sink.Status()
			}
			return appLogger.LokiStatus()
		},
		TokenLookup: func(service string) string {
			switch service {
			case "prometheus":
				return cfg.Server.Metrics.Auth.Tokens.Prometheus
			case "grafana":
				return cfg.Server.Metrics.Auth.Tokens.Grafana
			case "loki":
				return cfg.Server.Metrics.Auth.Tokens.Loki
			default:
				return ""
			}
		},
	}
	var tokens config.MetricsServiceTokens
	var generated []string
	if secretsReadable {
		tokens, generated, err = config.EnsureMetricsServiceTokens(configDir)
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("initialize metrics service tokens: %w", err)
		}
	}
	metricsOptions.PrometheusToken = tokens.Prometheus
	metricsOptions.GrafanaToken = tokens.Grafana
	metricsOptions.LokiToken = tokens.Loki
	cfg.Server.Metrics.Auth.Tokens = tokens
	if appLogger != nil {
		for _, key := range generated {
			appLogger.Audit(logger.AuditEvent{Event: "config.secret_generated", Actor: logger.AuditActor{Type: "system"}, Target: &logger.AuditTarget{Type: "config", ID: key}, Result: "success"})
		}
	}
	// Keep one registry/handler pair for middleware and every service route.
	m, metricsHandler := appmetrics.NewWithOptions(
		version, commitID, buildDate,
		cfg.Server.Metrics.IncludeRuntime, cfg.Server.Metrics.IncludeSystem, dataDir,
		metricsOptions,
	)
	db.SetMetrics(m)

	// Initialise Let's Encrypt autocert.Manager.
	// HTTP-01 (default) and TLS-ALPN-01 are both handled by autocert; DNS-01
	// (PART 36 custom domains) is handled separately by the DomainService and
	// served at handshake time ahead of autocert.
	// autocert.Manager.TLSConfig() includes the "acme-tls/1" ALPN protocol
	// required for TLS-ALPN-01 challenges per RFC 8737.
	var acmeMgr *autocert.Manager
	if cfg.Server.SSL.LetsEncrypt.Enabled &&
		(cfg.Server.SSL.LetsEncrypt.Challenge == "http-01" ||
			cfg.Server.SSL.LetsEncrypt.Challenge == "tls-alpn-01" ||
			cfg.Server.SSL.LetsEncrypt.Challenge == "") {
		cacheDir := filepath.Join(configDir, "ssl", "letsencrypt", ".acme-cache")
		if err := os.MkdirAll(cacheDir, 0700); err != nil {
			log.Printf("acme: could not create cache dir %s: %v — Let's Encrypt disabled", cacheDir, err)
		} else {
			leEmail := cfg.Server.SSL.LetsEncrypt.Email
			if leEmail == "" {
				leEmail = cfg.Server.Contact.Admin.Email
			}
			hosts := append([]string(nil), cfg.Server.Domains...)
			if len(cfg.Server.SSL.LetsEncrypt.Domains) > 0 {
				hosts = cfg.Server.SSL.LetsEncrypt.Domains
			} else if len(hosts) == 0 {
				if host := config.StartupFQDN(nil, cfg.Server.Mode); host != "" {
					hosts = []string{host}
				}
			}
			// HostPolicy must stay dynamic, not the static
			// autocert.HostWhitelist(hosts...): custom domains (PART 36) are
			// added and DNS-verified by users at runtime, long after this
			// autocert.Manager is constructed, so a whitelist frozen at
			// startup could never authorize ACME issuance for them. Every
			// TLS handshake re-checks the configured hosts first (no DB hit
			// for the common case), then falls back to the custom-domains
			// table for verified, active, non-wildcard domains.
			domainSvc := service.NewDomainService(db, cfg.Server.Features.CustomDomains)
			staticHosts := make(map[string]bool, len(hosts))
			for _, h := range hosts {
				staticHosts[h] = true
			}
			acmeMgr = &autocert.Manager{
				Prompt: autocert.AcceptTOS,
				HostPolicy: func(ctx context.Context, host string) error {
					if staticHosts[host] {
						return nil
					}
					ok, err := domainSvc.IsDomainVerifiedActive(ctx, host)
					if err != nil {
						return fmt.Errorf("acme/autocert: host policy check failed for %q: %w", host, err)
					}
					if !ok {
						return fmt.Errorf("acme/autocert: host %q not permitted", host)
					}
					return nil
				},
				Cache: autocert.DirCache(cacheDir),
				Email: leEmail,
			}
			if cfg.Server.SSL.LetsEncrypt.Staging {
				// Staging CA — certificates will not be trusted by browsers.
				acmeMgr.Client = &acme.Client{DirectoryURL: appssl.ACMEDirectoryURL(true)}
				log.Printf("acme: Let's Encrypt staging mode")
			}
			log.Printf("acme: autocert manager initialised (challenge=%s, cache=%s, hosts=%v)",
				cfg.Server.SSL.LetsEncrypt.Challenge, cacheDir, hosts)
		}
	}

	routeOptions := routecontract.Options{APIVersion: cfg.Server.APIVersion, AdminPath: cfg.Server.AdminPath}
	if routeOptions.APIVersion == "" {
		routeOptions.APIVersion = "v1"
	}
	if routeOptions.AdminPath == "" {
		routeOptions.AdminPath = "administration"
	}
	routeRegistry := routecontract.NewRegistry(routeOptions, nil)
	s := &Server{
		router:                          routecontract.WrapRouter(chi.NewRouter(), routeRegistry),
		routeRegistry:                   routeRegistry,
		restartRequested:                make(chan struct{}),
		startedAt:                       time.Now().UTC(),
		config:                          cfg,
		initialConfig:                   *cfg,
		lastReloadConfig:                cfg,
		mode:                            appMode,
		store:                           db,
		installationSecret:              installationSecret,
		previousInstallationSecret:      previousInstallationSecret,
		previousInstallationSecretUntil: previousInstallationSecretUntil,
		operatorTokenHash:               append([]byte(nil), operatorHash[:]...),
		healthDegradedReasons:           healthDegradedReasons,
		startupAdminToken:               startupOperatorToken(operatorTokenGenerated, operatorToken),
		startupSetupToken:               setupToken,
		startupSetupNeeded:              setupNeeded,
		adminPath:                       cfg.Server.AdminPath,
		scheduler:                       sched,
		webhookDispatcher:               webhookDispatcher,
		pgpManager:                      pgpManager,
		renderer:                        renderer,
		metrics:                         m,
		metricsHandler:                  metricsHandler,
		log:                             appLogger,
		pidFile:                         pidFile,
		acmeManager:                     acmeMgr,
		geoip:                           geoSvc,
		configDir:                       configDir,
		dataDir:                         dataDir,
		logDir:                          logDir,
		trustedProxies:                  config.NewTrustedProxyResolver(cfg.Server.TrustedProxies.Additional),
		Version:                         version,
		CommitID:                        commitID,
		BuildDate:                       buildDate,
		OfficialSite:                    officialSite,
	}
	webHeaders := cfg.Web.Headers
	s.webHeaders.Store(&webHeaders)
	providerRouteConditions := func() map[string]bool { return externalAuthRouteConditions(s.config) }
	routeRegistry.SetConditionResolver(providerRouteConditions)
	routeRegistry.PageRegistry().SetConditionResolver(providerRouteConditions)
	s.rootHealthAlias.Store(cfg.Healthz.RootAlias)
	sched.SetSSLRenewer(s.renewServerDNSCertificates)
	blocklistManager, blocklistErr := service.NewBlocklistManager(dataDir, cfg.Server.Security.Blocklists)
	if blocklistErr != nil {
		return nil, fmt.Errorf("initialize blocklists: %w", blocklistErr)
	}
	s.blocklists = blocklistManager
	warmMetadataCache := func() { logRuntimeMetadataCacheWarm(db, blocklistManager, geoSvc) }
	blocklistManager.SetUpdateCallback(warmMetadataCache)
	geoSvc.SetUpdateCallback(warmMetadataCache)
	warmMetadataCache()
	s.scheduler.SetBlocklistManager(blocklistManager)
	if s.adminPath == "" {
		s.adminPath = "administration"
	}
	if svcmgr.RestartsAfterExit75() {
		s.scheduler.SetUpdateRestartCallback(s.RequestUpdateRestart)
	}
	s.clusterRemoved.Store(config.ClusterRemovalPending(configDir))
	s.i2pManager = i2psvc.NewManager(context.Background(), i2pServiceConfig(s.config.Server.I2P), i2psvc.Directories{Config: configDir, Data: dataDir, Log: logDir})
	if s.config.Server.I2P.Enabled {
		s.scheduler.SetI2PChecker(serverI2PChecker{manager: s.i2pManager, getConfig: func() config.I2PConfig { return s.config.Server.I2P }})
	}
	roleConfig := cfg.Server.Users.Roles
	roleSeeds := make([]service.UserRoleSeed, 0, len(roleConfig.Available))
	defaultRoleID := strings.ToLower(strings.TrimSpace(roleConfig.Default))
	if defaultRoleID == "" {
		defaultRoleID = "user"
	}
	defaultRoleFound := false
	for _, name := range roleConfig.Available {
		if strings.EqualFold(strings.TrimSpace(name), defaultRoleID) {
			defaultRoleFound = true
		}
		permissions := roleConfig.Permissions[name]
		if len(permissions) == 0 {
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "admin":
				permissions = []string{"read", "write", "delete", "moderate"}
			case "user":
				permissions = []string{"read"}
			}
		}
		roleSeeds = append(roleSeeds, service.UserRoleSeed{Name: name, Permissions: permissions})
	}
	if len(roleSeeds) == 0 {
		roleSeeds = []service.UserRoleSeed{{Name: "admin", Permissions: []string{"read", "write", "delete", "moderate"}}, {Name: "user", Permissions: []string{"read"}}}
		defaultRoleID = "user"
		defaultRoleFound = true
	}
	if !defaultRoleFound {
		_ = db.Close()
		return nil, fmt.Errorf("configured default regular-user role %q is not in the available roles", defaultRoleID)
	}
	roleService := service.NewUserRoleService(db)
	if err := roleService.Seed(context.Background(), roleSeeds); err != nil {
		_ = db.Close()
		return nil, databaseStartupFailure("initialize regular-user roles", err)
	}
	s.allowlist = NewAllowlistLookup()
	if err := s.reloadAllowlist(); err != nil {
		_ = db.Close()
		return nil, databaseStartupFailure("load IP allowlist", err)
	}
	s.rateLimiter = NewRateLimiter()
	s.rateLimiter.SetPolicy(s.config.RateLimit)
	s.rateLimiter.SetMetrics(s.metrics)
	if err := s.rateLimiter.StartPersistence(context.Background(), s.store); err != nil {
		_ = db.Close()
		return nil, databaseStartupFailure("initialize rate limit persistence", err)
	}

	s.setupMiddleware()
	if err := s.setupRoutes(); err != nil {
		_ = db.Close()
		return nil, databaseStartupFailure("initialize database-backed server routes", err)
	}
	if joinServer := strings.TrimSpace(os.Getenv("CLUSTER_API_SERVER")); joinServer != "" {
		if strings.TrimSpace(os.Getenv("CLUSTER_API_KEY")) == "" {
			log.Printf("ERROR CLUSTER_API_SERVER requires CLUSTER_API_KEY")
		} else if s.clusterService != nil && !s.clusterService.NodeIdentityJoined() {
			s.clusterJoinPending.Store(true)
		}
	}

	return s, nil
}

func initializeClusterAPIKey(st *store.Store, configDir, appName string) error {
	if st == nil || !st.ClusterEnabled() {
		return nil
	}
	clusterService := service.NewClusterService(st)
	clusterService.SetConfigDir(configDir)
	key := os.Getenv("CLUSTER_API_KEY")
	joinServer := strings.TrimSpace(os.Getenv("CLUSTER_API_SERVER"))
	if key != "" && !service.ValidClusterAPIKeyFormat(key) {
		log.Printf("ERROR CLUSTER_API_KEY must contain 64 to 512 printable ASCII characters")
		key = ""
	}
	if joinServer == "" && !clusterService.NodeIdentityJoined() {
		if _, err := clusterService.InitializeClusterState(context.Background(), appName, key); err != nil {
			if errors.Is(err, service.ErrInvalidClusterAPIKey) {
				log.Printf("ERROR CLUSTER_API_KEY could not be initialized")
			} else {
				return fmt.Errorf("initialize CLUSTER_API_KEY state: %w", err)
			}
		}
		if key != "" {
			if _, err := clusterService.InitializeClusterAPIKey(context.Background(), key); err != nil {
				if errors.Is(err, service.ErrInvalidClusterAPIKey) {
					log.Printf("ERROR CLUSTER_API_KEY could not be initialized")
				} else {
					return fmt.Errorf("initialize CLUSTER_API_KEY state: %w", err)
				}
			}
		}
	}
	configured, err := clusterService.ClusterAPIKeyConfigured(context.Background())
	if err != nil {
		return fmt.Errorf("read cluster API key state: %w", err)
	}
	if configured {
		log.Printf("WARN CLUSTER_API_KEY is enabled: a non-expiring, unlimited global admin key. Not recommended; remove it when automation no longer needs it.")
	}
	return nil
}

func startMixedModeReplication(cfg *config.ServerConfig, st *store.Store, dataDir, schemaVersion string, clusterService *service.ClusterService) error {
	if cfg == nil || st == nil || !cfg.Server.Database.Sync.Enabled || len(cfg.Server.Database.Replicas) == 0 {
		return nil
	}
	targets, err := store.OpenReplicationTargets(st.DriverName(), cfg.Server.Database.Sync.Enabled, cfg.Server.Database.Replicas, dataDir, cfg.Paths.Backup)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return nil
	}
	closeTargets := func() {
		for _, target := range targets {
			_ = target.Store.Close()
		}
	}
	if clusterService == nil {
		closeTargets()
		return errors.New("cluster service is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	clusterID, err := clusterService.EnsureClusterID(ctx)
	cancel()
	if err != nil {
		closeTargets()
		return fmt.Errorf("resolve cluster identity: %w", err)
	}
	nodeID := strings.TrimSpace(cfg.Server.Cluster.NodeID)
	if nodeID == "" {
		nodeID = service.ClusterNodeID()
	}
	interval := 5 * time.Second
	if configured := strings.TrimSpace(cfg.Server.Database.Sync.Interval); configured != "" {
		interval, err = time.ParseDuration(configured)
		if err != nil || interval <= 0 {
			closeTargets()
			return fmt.Errorf("invalid db.sync.interval %q", configured)
		}
	}
	if err := st.StartReplication(context.Background(), clusterID, nodeID, schemaVersion, interval, targets); err != nil {
		closeTargets()
		return err
	}
	return nil
}

func mountMetricsRoutes(router chi.Router, prefix string, handler http.Handler) {
	router.Get(prefix, handler.ServeHTTP)
	router.Get(prefix+"/{service}", handler.ServeHTTP)
}

// setupMiddleware configures HTTP middleware
func (s *Server) setupMiddleware() {
	s.warnInvalidAllowlistEntries()
	s.router.Use(contentNegotiationMiddleware(s.config.Server.APIBasePath(), s.config.Server.AdminPath, s.routeRegistry))
	// Request metadata and normalization run before middleware that can return
	// early, including restore and removed-node maintenance responses.
	s.router.Use(outputDebugMiddleware(s.config.CLI.Debug))
	s.router.Use(responseTimeFloorMiddleware)
	s.router.Use(SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders))
	s.router.Use(middleware.RequestID)
	s.router.Use(s.buildStampCookieMiddleware)
	buildStamp := s.buildStamp()
	s.router.Use(buildStampHeaderMiddleware(buildStamp))
	// Real IP middleware only trusts forwarding headers from configured proxies.
	s.router.Use(realIPMiddleware(s.trustedProxies, s.config.Server.TrustedProxies.ClientIPHeader))
	// Access logging wraps URL normalization so redirects and rejected paths are logged.
	s.router.Use(accessLogMiddleware(s.log))
	// Recover panics from every later middleware and route; the outer access log
	// observes the final error status while the request ID and build stamp remain set.
	s.router.Use(middleware.Recoverer)
	s.router.Use(URLNormalizeMiddleware)
	s.router.Use(PathSecurityMiddleware)
	s.router.Use(DatabaseMirrorSyncMaintenanceMiddleware(func() bool { return s.store.MirrorSyncing() }, config.NormalizeBaseURL(s.config.Server.BaseURL)+s.config.Server.APIBasePath()))
	s.router.Use(baseURLPathMiddleware(s.config.Server.BaseURL))
	s.router.Use(s.clusterJoinMaintenanceMiddleware)
	s.router.Use(s.allowlistMiddleware)
	s.router.Use(s.blocklistMiddleware)
	s.router.Use(RateLimitMiddleware(s.rateLimiter))
	s.router.Use(s.geoIPMiddleware)
	s.router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.isTorRequest(r) {
				r = r.WithContext(config.WithOverlayHost(r.Context(), s.torManager.OnionAddress()))
			} else if s.isI2PRequest(r) {
				r = r.WithContext(config.WithOverlayHost(r.Context(), s.i2pManager.Status().EepsiteAddress))
			} else if s.config.Server.Tor.Expose && s.torManager != nil && s.torManager.IsRunning() {
				host := r.Host
				if name, _, err := net.SplitHostPort(host); err == nil {
					host = name
				}
				host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
				if !strings.HasSuffix(host, ".onion") && !strings.HasSuffix(host, ".i2p") {
					r = r.WithContext(config.WithOnionAdvertisement(r.Context(), s.torManager.OnionAddress()))
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	s.router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			source := service.AuditSourceFromContext(r.Context())
			if source != "mcp" {
				source = "web"
				base := strings.TrimRight(config.NormalizeBaseURL(s.config.Server.BaseURL), "/")
				apiPath := base + s.config.Server.APIBasePath()
				if r.URL.Path == apiPath || strings.HasPrefix(r.URL.Path, apiPath+"/") || r.URL.Path == base+"/api/mcp" || r.URL.Path == base+"/api/swagger" {
					source = "api"
				}
			}
			r = r.WithContext(service.WithAuditSource(r.Context(), source))
			next.ServeHTTP(w, r)
		})
	})
	s.router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.restoreMaintenance.Load() {
				path := strings.TrimSuffix(r.URL.Path, "/")
				healthPath := path == "/healthz" || path == "/api/healthz" ||
					strings.HasSuffix(path, "/server/healthz") || strings.HasSuffix(path, "/server/healthz.txt")
				if healthPath {
					handler.MaintenanceHealthHandler(s.Version, s.CommitID, s.BuildDate, s.mode.String(), nil, s.maintenancePages)(w, r)
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Maintenance-Mode", "true")
				w.Header().Set("Retry-After", "5")
				if strings.HasPrefix(path, "/api/") || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
					w.Header().Set("Content-Type", "application/json; charset=utf-8")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"ok":false,"error":"MAINTENANCE","message":"Server restore is in progress"}`))
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Maintenance - Caslink</title></head><body><main><h1>Restore in progress</h1><p>The server is restoring a verified backup. Try again shortly.</p></main></body></html>`))
				return
			}
			if s.clusterRemoved.Load() && !clusterRemovedAllowedPath(r.URL.Path, s.adminPath) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"ok":false,"error":"NODE_REMOVED","message":"This node was removed from the cluster and requires re-joining."}`))
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	// HTTP metrics middleware — records request counts, latency, and sizes.
	// Runs after path normalization so labels use clean paths.
	if s.config.Server.Metrics.Enabled {
		s.router.Use(s.metrics.Middleware)
	}

	// Request counter middleware — increments reqTotal, activeConn, and the
	// rolling 24h ring buffer used by /server/healthz stats per AI.md PART 13.
	s.router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt64(&s.reqTotal, 1)
			atomic.AddInt64(&s.activeConn, 1)
			defer atomic.AddInt64(&s.activeConn, -1)

			// Write into the current minute slot of the ring buffer.
			nowMin := time.Now().Unix() / 60
			slot := int(nowMin % 1440)
			prevSlot := atomic.LoadInt64(&s.reqWinSlot)
			if prevSlot != nowMin {
				// New minute — zero the slot before writing to it.
				if atomic.CompareAndSwapInt64(&s.reqWinSlot, prevSlot, nowMin) {
					atomic.StoreInt64(&s.reqWindow[slot], 0)
				}
			}
			atomic.AddInt64(&s.reqWindow[slot], 1)

			next.ServeHTTP(w, r)
		})
	})

	// Timeout middleware (30 second timeout)
	// Language selection per AI.md PART 31: ?lang= query param > lang cookie > Accept-Language > default (en)
	s.router.Use(i18n.LanguageMiddleware)

	s.router.Use(middleware.Timeout(30 * time.Second))

	// CORS merges explicit origins, configured DOMAINs, and trusted-proxy
	// learning. The default wildcard is narrowed as soon as a domain is known.
	var origins []string
	if s.config.Web.CORS != "" && s.config.Web.CORS != "*" {
		origins = strings.Split(s.config.Web.CORS, ",")
		for i := range origins {
			origins[i] = strings.TrimSpace(origins[i])
		}
	}
	if s.config.Web.CORS != "" {
		corsHandler := cors.New(cors.Options{
			AllowOriginFunc: func(origin string) bool {
				for _, configured := range origins {
					if origin == configured {
						return true
					}
				}
				u, err := url.Parse(origin)
				if err != nil || u.Host == "" {
					return false
				}
				name := strings.ToLower(u.Hostname())
				for _, domain := range s.config.Server.Domains {
					if origin == "https://"+domain {
						return true
					}
				}
				if config.DomainAllowed(name, s.config.Server.Domains, s.mode.IsDevelopment()) {
					return true
				}
				return s.config.Web.CORS == "*" && len(s.config.Server.Domains) == 0 && !config.LearnedOriginsExist()
			},
			AllowedMethods:   []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
			AllowedHeaders:   []string{"Content-Type", "Accept", "X-Requested-With", "Authorization", "X-CSRF-Token", "X-XSRF-Token", "MCP-Protocol-Version", "Mcp-Method", "Mcp-Name"},
			ExposedHeaders:   []string{"Link"},
			AllowCredentials: s.config.Web.CORS != "*" || len(s.config.Server.Domains) > 0,
			MaxAge:           86400,
		})
		s.router.Use(corsHandler.Handler)
	}
}

func (s *Server) warnInvalidAllowlistEntries() {
	s.warnInvalidAllowlistEntriesFrom(s.config)
}

func (s *Server) warnInvalidAllowlistEntriesFrom(cfg *config.ServerConfig) {
	entries := cfg.Security.Allowlist
	if len(entries) == 0 {
		entries = cfg.Server.Security.Allowlist
	}
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		value := strings.TrimSpace(entry.CIDR)
		prefix, err := allowlistPrefix(value)
		if err != nil {
			if _, warned := s.allowlistWarnings.LoadOrStore("invalid:"+value, struct{}{}); !warned {
				log.Printf("[config] WARN invalid security.allowlist entry skipped")
			}
			continue
		}
		cidr := prefix.String()
		if _, duplicate := seen[cidr]; duplicate {
			if _, warned := s.allowlistWarnings.LoadOrStore("duplicate:"+cidr, struct{}{}); !warned {
				log.Printf("[config] WARN duplicate security.allowlist entry skipped")
			}
			continue
		}
		seen[cidr] = struct{}{}
	}
}

func (s *Server) reloadAllowlist() error {
	return s.reloadAllowlistFrom(s.config)
}

func (s *Server) reloadAllowlistFrom(cfg *config.ServerConfig) error {
	s.warnInvalidAllowlistEntriesFrom(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	entries := make(map[string]AllowlistEntry)
	seeds := cfg.Security.Allowlist
	if len(seeds) == 0 {
		seeds = cfg.Server.Security.Allowlist
	}
	for _, seed := range seeds {
		prefix, err := allowlistPrefix(seed.CIDR)
		if err != nil {
			continue
		}
		cidr := prefix.String()
		if _, exists := entries[cidr]; exists {
			continue
		}
		entries[cidr] = AllowlistEntry{CIDR: cidr, Description: seed.Description, AddedBy: "config"}
	}
	rows, err := s.store.ServerDB.QueryContext(ctx, `SELECT cidr,description,added_at,added_by FROM `+s.store.SecurityAllowlistTable())
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var entry AllowlistEntry
		var addedAt string
		if err := rows.Scan(&entry.CIDR, &entry.Description, &addedAt, &entry.AddedBy); err != nil {
			return err
		}
		prefix, err := allowlistPrefix(entry.CIDR)
		if err != nil {
			return fmt.Errorf("invalid stored allowlist CIDR %q: %w", entry.CIDR, err)
		}
		entry.CIDR = prefix.String()
		if _, configEntry := entries[entry.CIDR]; configEntry {
			continue
		}
		entry.AddedAt, _ = time.Parse(time.RFC3339Nano, addedAt)
		entries[entry.CIDR] = entry
	}
	if err := rows.Err(); err != nil {
		return err
	}
	loaded := make([]AllowlistEntry, 0, len(entries))
	for _, entry := range entries {
		loaded = append(loaded, entry)
	}
	if err := s.allowlist.Load(loaded); err != nil {
		return err
	}
	atomic.StoreInt64(&s.allowlistRefreshedAt, time.Now().UnixNano())
	return nil
}

func (s *Server) refreshSharedAllowlistIfStale() {
	const refreshInterval = 2 * time.Second
	now := time.Now()
	last := atomic.LoadInt64(&s.allowlistRefreshedAt)
	if last != 0 && now.Sub(time.Unix(0, last)) < refreshInterval {
		return
	}
	s.allowlistRefreshMu.Lock()
	defer s.allowlistRefreshMu.Unlock()
	last = atomic.LoadInt64(&s.allowlistRefreshedAt)
	if last != 0 && time.Since(time.Unix(0, last)) < refreshInterval {
		return
	}
	if err := s.reloadAllowlist(); err != nil {
		atomic.StoreInt64(&s.allowlistRefreshedAt, time.Now().UnixNano())
		log.Printf("[server] WARN allowlist refresh failed")
	}
}

func clusterRemovedAllowedPath(path, adminPath string) bool {
	if path == "/healthz" || path == "/api/healthz" || strings.HasSuffix(path, "/server/healthz") {
		return true
	}
	for _, suffix := range []string{"/" + adminPath + "/login", "/" + adminPath + "/setup", "/" + adminPath + "/nodes/add"} {
		if strings.HasSuffix(path, suffix) || strings.Contains(path, suffix+"/") {
			return true
		}
	}
	for _, suffix := range []string{"/setup", "/setup/verify", "/setup/account", "/setup/token", "/setup/config", "/setup/security", "/setup/services", "/setup/complete", "/setup/recovery"} {
		if strings.HasSuffix(path, "/server/"+adminPath+suffix) {
			return true
		}
	}
	return strings.HasPrefix(path, "/static/")
}

func registerDevelopmentErrorRoute(router chi.Router, enabled bool, handler http.HandlerFunc) {
	if enabled {
		router.Get("/debug/error500", handler)
	}
}

func initializeOptionalOIDCHandler(authService *service.AuthService, cfg *config.ServerConfig, renderer *tmpl.Renderer) *handler.OIDCHandler {
	if cfg == nil {
		return nil
	}
	oidcHandler, err := handler.NewOIDCHandler(authService, cfg, renderer)
	if err != nil {
		log.Printf("[server] external identity-provider sign-in unavailable: %v", err)
		cfg.Server.Auth.OIDC.Enabled = false
		cfg.Server.Auth.SAML.Enabled = false
		return nil
	}
	return oidcHandler
}

func externalAuthRouteConditions(cfg *config.ServerConfig) map[string]bool {
	conditions := map[string]bool{
		"healthz.root_alias":                       false,
		"OIDC provider {provider} enabled":         false,
		"LDAP provider {provider} enabled":         false,
		"at least one LDAP provider enabled":       false,
		"SAML provider {provider} enabled":         false,
		"at least one SAML provider enabled":       false,
		"any OIDC, LDAP, or SAML provider enabled": false,
	}
	if cfg == nil {
		return conditions
	}
	conditions["healthz.root_alias"] = cfg.Healthz.RootAlias
	for _, provider := range cfg.Server.Auth.OIDC.Providers {
		conditions["OIDC provider {provider} enabled"] = conditions["OIDC provider {provider} enabled"] || cfg.Server.Auth.OIDC.Enabled && provider.IsEnabled()
	}
	for _, provider := range cfg.Server.Auth.LDAP.Providers {
		conditions["LDAP provider {provider} enabled"] = conditions["LDAP provider {provider} enabled"] || cfg.Server.Auth.LDAP.Enabled && provider.IsEnabled()
	}
	for _, provider := range cfg.Server.Auth.SAML.Providers {
		conditions["SAML provider {provider} enabled"] = conditions["SAML provider {provider} enabled"] || cfg.Server.Auth.SAML.Enabled && provider.IsEnabled()
	}
	conditions["at least one LDAP provider enabled"] = conditions["LDAP provider {provider} enabled"]
	conditions["at least one SAML provider enabled"] = conditions["SAML provider {provider} enabled"]
	conditions["any OIDC, LDAP, or SAML provider enabled"] = conditions["OIDC provider {provider} enabled"] || conditions["LDAP provider {provider} enabled"] || conditions["SAML provider {provider} enabled"]
	return conditions
}

func externalAuthUnavailableHandler(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"ok":false,"error":"SERVICE_UNAVAILABLE","message":"External sign-in is unavailable"}`)
		return
	}
	http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
}

// setupRoutes configures HTTP routes
func (s *Server) setupRoutes() error {
	var errorPages *handler.PagesHandler
	s.router.NotFound(func(w http.ResponseWriter, r *http.Request) {
		if binaryTextNotFound, _ := r.Context().Value(binaryTextNotFoundContextKey{}).(bool); binaryTextNotFound {
			writeBinaryTextNotFound(w, r.Method == http.MethodHead)
			return
		}
		if notAcceptable, _ := r.Context().Value(frontendNotAcceptableContextKey{}).(bool); notAcceptable {
			writeNotAcceptable(w, r.Method == http.MethodHead)
			return
		}
		if errorPages == nil {
			http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
			return
		}
		errorPages.RenderError(w, r, http.StatusNotFound)
	})
	s.router.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		allowed := make([]string, 0, 7)
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
			if s.router.Match(chi.NewRouteContext(), method, r.URL.Path) {
				allowed = append(allowed, method)
			}
		}
		if len(allowed) > 0 {
			w.Header().Set("Allow", strings.Join(allowed, ", "))
		}
		if errorPages == nil {
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		errorPages.RenderError(w, r, http.StatusMethodNotAllowed)
	})

	// Determine the configurable admin path (default "administration" per spec)
	adminPath := s.config.Server.AdminPath
	if adminPath == "" {
		adminPath = "administration"
	}

	rateLimiter := s.rateLimiter

	// Create services
	urlService := service.NewURLService(s.store)
	urlService.SetGeoIP(s.geoip)
	federationService, err := service.NewFederationService(s.store, s.dataDir, s.config.Server.Features.Federation.Enabled)
	if err != nil {
		return fmt.Errorf("initialize federation: %w", err)
	}
	authService := s.newAuthService()
	rateLimiter.SetSessionIdentityResolver(sessionRateLimitIdentityResolver(authService))
	authService.SetWebhookDispatcher(s.webhookDispatcher)
	auditService := service.NewAuditService(s.store)
	authService.SetAuditService(auditService)
	cliReleaseDir := s.config.Client.BinaryDownload.Dir
	if strings.TrimSpace(cliReleaseDir) == "" {
		cliReleaseDir = filepath.Join(s.dataDir, "cli")
	}
	cliCatalog, err := binarydist.NewCatalog(cliReleaseDir, "caslink-cli", func(name string) {
		log.Printf("[server] WARN invalid CLI release file %q", filepath.Base(name))
	})
	if err != nil {
		return fmt.Errorf("initialize CLI release catalog: %w", err)
	}
	s.cliBinaryHandler = &binarydist.DownloadHandler{
		Catalog: cliCatalog, Project: "caslink",
		Record: func(event binarydist.AuditEvent) {
			details, _ := json.Marshal(event.Fields)
			_ = auditService.RecordEvent(service.WithAuditSource(context.Background(), "api"), nil, "system", event.Event, "cli binary", string(details), fmt.Sprint(event.Fields["client_ip"]), "")
		},
	}
	s.router.Use(PrivacySignalMiddleware(auditService, s.log, s.config.Web.Headers))
	s.router.Use(SessionCookieMiddleware(authService))
	s.router.Use(PasswordChangeRestrictionMiddleware(authService, s.config.Server.APIBasePath()))
	s.router.Use(IPBlockMiddleware(authService))
	lockout := s.config.Server.Security.AccountLockout
	policy := service.DefaultAccountLockoutPolicy()
	policy.SoftAttempts, policy.HardAttempts, policy.PermanentAttempts = lockout.SoftLockAttempts, lockout.HardLockAttempts, lockout.PermanentLockAttempts
	if duration, err := time.ParseDuration(lockout.SoftLockWindow); err == nil {
		policy.SoftWindow = duration
	}
	if duration, err := time.ParseDuration(lockout.SoftLockDuration); err == nil {
		policy.SoftDuration = duration
	}
	if duration, err := time.ParseDuration(lockout.HardLockWindow); err == nil {
		policy.HardWindow = duration
	}
	if duration, err := time.ParseDuration(lockout.HardLockDuration); err == nil {
		policy.HardDuration = duration
	}
	if duration, err := time.ParseDuration(lockout.PermanentLockWindow); err == nil {
		policy.PermanentWindow = duration
	}
	for key, target := range map[string]*int{"security.account_lockout.soft_lock_attempts": &policy.SoftAttempts, "security.account_lockout.hard_lock_attempts": &policy.HardAttempts, "security.account_lockout.permanent_lock_attempts": &policy.PermanentAttempts} {
		if value, ok, err := s.store.GetConfigValue(key); err == nil && ok {
			if parsed, e := strconv.Atoi(value); e == nil && parsed > 0 {
				*target = parsed
			}
		}
	}
	for key, target := range map[string]*time.Duration{"security.account_lockout.soft_lock_window": &policy.SoftWindow, "security.account_lockout.soft_lock_duration": &policy.SoftDuration, "security.account_lockout.hard_lock_window": &policy.HardWindow, "security.account_lockout.hard_lock_duration": &policy.HardDuration, "security.account_lockout.permanent_lock_window": &policy.PermanentWindow} {
		if value, ok, err := s.store.GetConfigValue(key); err == nil && ok {
			if parsed, e := time.ParseDuration(value); e == nil && parsed > 0 {
				*target = parsed
			}
		}
	}
	authService.SetAccountLockoutPolicy(policy)
	var encryptionKey []byte
	if k, err := appcrypto.DecodeKey(s.config.Server.Security.RuntimeEncryptionKey()); err == nil {
		encryptionKey = k
		if err := s.store.SetMFAEncryptionKey(encryptionKey); err != nil {
			return fmt.Errorf("set MFA encryption key: %w", err)
		}
	} else {
		log.Printf("Warning: security.encryption_key is not configured/valid — TOTP operations are unavailable: %v", err)
	}
	totpService := service.NewTOTPService(s.store, encryptionKey, s.config.Server.Security.RuntimeEncryptionKeyVersion())
	s.totpService = totpService
	emailService := service.NewEmailService(s.config)
	s.emailService = emailService
	qrService := service.NewQRService(s.store)
	qrService.SetMetrics(s.metrics)
	orgService := service.NewOrgService(s.store)
	orgService.SetDefaultVisibility(s.config.Server.Orgs.Profile.DefaultVisibility)
	orgService.SetOrgPreferenceDefaults(s.config.Server.Orgs.Members.DefaultRole, s.config.Server.Orgs.Members.Require2FA, s.config.Server.Orgs.Members.AllowInvites)
	inviteService := service.NewInviteService(s.store)
	domainService := service.NewDomainService(s.store, s.config.Server.Features.CustomDomains)
	s.domainService = domainService
	// Enable DNS-01 certificate issuance for custom domains (PART 36). Requires
	// a valid 32-byte encryption key to store DNS provider credentials and the
	// issued private key at rest; without it, DNS-01 stays disabled and the
	// SSL endpoints report ErrSSLNotConfigured.
	if len(encryptionKey) == appcrypto.KeySize {
		if issuer, err := acmedns.NewACMEIssuer(s.config.Server.SSL.LetsEncrypt.Email, s.config.Server.SSL.LetsEncrypt.Staging); err != nil {
			log.Printf("Warning: DNS-01 ACME issuer init failed (custom-domain DNS-01 SSL disabled): %v", err)
		} else {
			domainService.EnableDNS01SSL(
				issuer,
				encryptionKey,
				s.config.Server.Security.RuntimeEncryptionKeyVersion(),
				s.config.Server.SSL.LetsEncrypt.Email,
				s.config.Server.SSL.LetsEncrypt.Staging,
				nil,
			)
		}
	}
	analyticsService := service.NewAnalyticsService(s.store)
	bulkService := service.NewBulkService(s.store, urlService)
	userAdminService := service.NewUserAdminService(s.store)
	s.scheduler.SetAuditService(auditService)
	s.scheduler.SetMetrics(s.metrics)
	s.scheduler.SetDomainService(domainService)

	// Token service (needed by user handler and bearer middleware)
	tokenService := service.NewTokenService(s.store)
	rateLimiter.SetTokenService(tokenService, s.operatorHashSnapshot())
	rateLimiter.SetSetupTokenValidator(func(token string) bool {
		return config.ValidateSetupToken(s.configDir, token)
	})
	tokenPolicy := s.config.Server.Security.Tokens
	defaultTokenExpiry, err := config.ParseTokenPolicyDuration(tokenPolicy.DefaultExpiry, true)
	if err != nil {
		return fmt.Errorf("parse token default expiry: %w", err)
	}
	maxTokenExpiry, err := config.ParseTokenPolicyDuration(tokenPolicy.MaxExpiry, false)
	if err != nil {
		return fmt.Errorf("parse token maximum expiry: %w", err)
	}
	rotationReminder, err := config.ParseTokenPolicyDuration(tokenPolicy.RotationReminder, false)
	if err != nil {
		return fmt.Errorf("parse token rotation reminder: %w", err)
	}
	tokenService.SetExpiryPolicy(defaultTokenExpiry, maxTokenExpiry, rotationReminder)
	orgService.SetTokenExpiryPolicy(
		time.Duration(s.config.Server.Orgs.Tokens.ExpirationDays)*24*time.Hour,
		time.Duration(s.config.Server.Orgs.Tokens.MaxExpiryDays)*24*time.Hour,
	)
	var billingService *service.BillingService
	if len(encryptionKey) == appcrypto.KeySize {
		billing, err := service.NewBillingService(s.store, encryptionKey)
		if err != nil {
			return fmt.Errorf("initialize billing service: %w", err)
		}
		billingService = billing
		s.billingService = billingService
		billingService.SetBillingNotifier(func(ctx context.Context, to, locale, event, reference string) error {
			return emailService.SendBillingNotice(to, locale, event, reference)
		})
	}

	// WebAuthn service — RPID and origin derived from the resolved public host.
	// Failures are non-fatal; passkey endpoints will return 503 when nil.
	var webauthnSvc *service.WebAuthnService
	if fqdn := config.StartupFQDN(s.config.Server.Domains, s.config.Server.Mode); fqdn != "" {
		scheme := "http"
		if s.config.Server.SSL.Enabled {
			scheme = "https"
		}
		origin := config.StartupOrigin(s.config)
		if origin == "" {
			origin = scheme + "://" + fqdn
		}
		var webauthnErr error
		webauthnSvc, webauthnErr = service.NewWebAuthnService(s.store, fqdn, origin)
		if webauthnErr != nil {
			log.Printf("[webauthn] service init failed (passkeys disabled): %v", webauthnErr)
			webauthnSvc = nil
		}
	}

	// Create handlers
	notificationService := service.NewNotificationService(s.store)
	s.notificationService = notificationService
	s.scheduler.SetNotificationService(notificationService)
	if s.store.HasMirror() {
		var recoveryNotificationPending atomic.Bool
		s.scheduler.SetDatabaseMirrorSync(config.DatabaseMirrorSyncInterval.String(), func(ctx context.Context) error {
			wasDegraded := s.store.Degraded()
			if err := s.store.SyncMirror(ctx); err != nil {
				return err
			}
			if wasDegraded {
				recoveryNotificationPending.Store(true)
			}
			if !recoveryNotificationPending.Load() {
				return nil
			}
			err := notificationService.NotifyAdminsEvent(ctx, "database_recovered", "success", "Database recovered", "The remote database is back. Local mirror changes were reconciled, and conflicting remote values were kept.")
			if err != nil {
				return err
			}
			outage, replayed, conflicts := s.store.MirrorRecoveryStats()
			queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
			defer cancelQuery()
			rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT email FROM admins WHERE disabled=0 AND COALESCE(email,'')<>'' ORDER BY id`)
			if err != nil {
				return err
			}
			var addresses []string
			for rows.Next() {
				var address string
				if err := rows.Scan(&address); err != nil {
					_ = rows.Close()
					return err
				}
				addresses = append(addresses, address)
			}
			if err := errors.Join(rows.Err(), rows.Close()); err != nil {
				return err
			}
			for _, address := range addresses {
				err := emailService.SendDatabaseRecovered(address, outage, replayed, conflicts)
				if err != nil {
					return err
				}
			}
			recoveryNotificationPending.Store(false)
			return nil
		})
	}
	s.scheduler.SetDiskLowEmailSender(func(ctx context.Context, path string, usedPercent float64, free uint64, threshold int) error {
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		defer cancelQuery()
		rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT email FROM admins WHERE disabled=0 AND COALESCE(email,'')<>'' ORDER BY id`)
		if err != nil {
			return err
		}
		var sendErr error
		for rows.Next() {
			var address string
			if err := rows.Scan(&address); err != nil {
				sendErr = errors.Join(sendErr, err)
				break
			}
			if err := emailService.SendDiskLow(address, path, usedPercent, free, threshold); err != nil {
				sendErr = errors.Join(sendErr, err)
			}
		}
		sendErr = errors.Join(sendErr, rows.Err(), rows.Close())
		return sendErr
	})
	s.scheduler.SetDatabaseErrorEmailSender(func(ctx context.Context, since time.Time, probeError string) error {
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		defer cancelQuery()
		rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT email FROM admins WHERE disabled=0 AND COALESCE(email,'')<>'' ORDER BY id`)
		if err != nil {
			return err
		}
		var sendErr error
		for rows.Next() {
			var address string
			if err := rows.Scan(&address); err != nil {
				sendErr = errors.Join(sendErr, err)
				break
			}
			if err := emailService.SendDatabaseError(address, since, probeError); err != nil {
				sendErr = errors.Join(sendErr, err)
			}
		}
		sendErr = errors.Join(sendErr, rows.Err(), rows.Close())
		return sendErr
	})
	s.store.SetDatabaseDegradedHandler(s.scheduler.HandleDatabaseDegraded)
	failurePreferences := service.NewAdminPreferenceService(s.store)
	s.scheduler.SetFailureEmailSender(func(ctx context.Context, event, taskName, taskError string, nextRun time.Time) error {
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		defer cancelQuery()
		rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT id,email FROM admins WHERE disabled=0 AND COALESCE(email,'')<>'' ORDER BY id`)
		if err != nil {
			return err
		}
		var sendErr error
		for rows.Next() {
			var adminID int64
			var address string
			if err := rows.Scan(&adminID, &address); err != nil {
				sendErr = errors.Join(sendErr, err)
				break
			}
			preferences, err := failurePreferences.Get(ctx, adminID)
			if err != nil {
				sendErr = errors.Join(sendErr, err)
				continue
			}
			if !preferences.Notifications.Email[event] {
				continue
			}
			if err := emailService.SendScheduledTaskFailure(address, event, taskName, taskError, nextRun); err != nil {
				sendErr = errors.Join(sendErr, err)
			}
		}
		return errors.Join(sendErr, rows.Err(), rows.Close())
	})
	urlHandler := handler.NewURLHandler(urlService, analyticsService, s.renderer, s.config)
	urlHandler.SetNotificationService(notificationService)
	urlHandler.SetResourceResolvers(authService, orgService)
	urlHandler.SetFederationService(federationService)
	graphqlResolver := graphql.NewResolver(urlService, graphql.Info{
		Version:   s.Version,
		CommitID:  s.CommitID,
		BuildDate: s.BuildDate,
		Mode:      s.mode.String(),
	})
	qrHandler := handler.NewQRHandler(qrService, urlService, s.config)
	bulkHandler := handler.NewBulkHandler(bulkService)
	adminHandler := handler.NewAdminHandler(authService, userAdminService, auditService, domainService, s.scheduler, s.Version, s.mode.String(), adminPath, s.config, s.configDir, s.store, func() *apktor.TorManager { return s.torManager })
	adminHandler.SetProcessStartedAt(s.startedAt)
	s.adminHandler = adminHandler
	s.clusterService = adminHandler.ClusterService()
	adminHandler.SetAllowlistRefresh(s.reloadAllowlist)
	adminHandler.SetOperatorTokenRegenerator(func(ctx context.Context, admin *service.Admin, r *http.Request, currentPassword, serverToken, totpCode, challengeID, assertion string) (string, error) {
		cookie, err := r.Cookie(authService.SessionCookieName("admin"))
		if err != nil || cookie.Value == "" {
			return "", service.ErrInvalidWebSession
		}
		authMethod, err := authService.AdminSessionAuthMethod(ctx, cookie.Value)
		if err != nil {
			return "", err
		}
		passkeyAuth := challengeID != "" && assertion != ""
		if authMethod == "passkey" {
			if !passkeyAuth || currentPassword != "" || serverToken != "" || totpCode != "" {
				return "", errors.New("reauthentication failed")
			}
			fingerprint, ok := r.Context().Value(handler.CredentialFingerprintContextKey).(string)
			if !ok || webauthnSvc == nil || webauthnSvc.VerifyReauthentication("admin:"+strconv.FormatInt(admin.ID, 10), challengeID, fingerprint, []byte(assertion), r) != nil {
				return "", errors.New("reauthentication failed")
			}
		} else {
			if passkeyAuth {
				return "", errors.New("reauthentication failed")
			}
			switch authMethod {
			case "password":
				if serverToken != "" || authService.VerifyAdminPassword(ctx, admin.ID, currentPassword) != nil {
					return "", errors.New("reauthentication failed")
				}
			case "server_token":
				if currentPassword != "" || !config.ValidOperatorToken(serverToken) {
					return "", errors.New("reauthentication failed")
				}
				digest := sha256.Sum256([]byte(serverToken))
				if subtle.ConstantTimeCompare(digest[:], s.operatorHashSnapshot()) != 1 {
					return "", errors.New("reauthentication failed")
				}
			default:
				return "", service.ErrInvalidWebSession
			}
		}
		if admin.TOTPEnabled && !passkeyAuth {
			secret, err := totpService.GetTOTPSecretFor("admin", admin.ID)
			if err != nil || !totpService.VerifyTOTPCode(secret, totpCode) {
				return "", errors.New("reauthentication failed")
			}
		} else if totpCode != "" {
			return "", errors.New("reauthentication failed")
		}
		replacement, err := config.GenerateOperatorToken()
		if err != nil {
			return "", err
		}
		if err := config.SetSecretValue(s.configDir, "server.operator_token", replacement); err != nil {
			return "", err
		}
		if err := s.reloadOperatorSecret(); err != nil {
			return "", err
		}
		if s.store.ClusterEnabled() {
			clusterSecrets := service.NewClusterService(s.store)
			clusterSecrets.SetConfigDir(s.configDir)
			if err := clusterSecrets.SyncSecrets(ctx); err != nil {
				return "", fmt.Errorf("propagate operator token to cluster: %w", err)
			}
		}
		clientIP := config.NormalizeClientIP(config.PeerIP(r.RemoteAddr))
		if err := auditService.RecordEvent(ctx, &admin.ID, "admin", "security.operator_token_regenerated", "server.operator_token", "", clientIP, r.UserAgent()); err != nil {
			return "", fmt.Errorf("record operator token regeneration audit event: %w", err)
		}
		return replacement, nil
	})
	adminHandler.SetClusterAPIKeyAction(func(ctx context.Context, admin *service.Admin, r *http.Request, remove bool, key, reason, currentPassword, serverToken, totpCode, challengeID, assertion string) error {
		cookie, err := r.Cookie(authService.SessionCookieName("admin"))
		if err != nil || cookie.Value == "" {
			return service.ErrInvalidWebSession
		}
		authMethod, err := authService.AdminSessionAuthMethod(ctx, cookie.Value)
		if err != nil {
			return err
		}
		passkeyAuth := challengeID != "" && assertion != ""
		verifyPasskey := func() error {
			if !passkeyAuth {
				return errors.New("reauthentication failed")
			}
			fingerprint, ok := r.Context().Value(handler.CredentialFingerprintContextKey).(string)
			if !ok || webauthnSvc == nil || webauthnSvc.VerifyReauthentication("admin:"+strconv.FormatInt(admin.ID, 10), challengeID, fingerprint, []byte(assertion), r) != nil {
				return errors.New("reauthentication failed")
			}
			return nil
		}
		if authMethod == "passkey" {
			if currentPassword != "" || serverToken != "" || totpCode != "" || verifyPasskey() != nil {
				return errors.New("reauthentication failed")
			}
		} else {
			switch authMethod {
			case "password":
				if serverToken != "" || authService.VerifyAdminPassword(ctx, admin.ID, currentPassword) != nil {
					return errors.New("reauthentication failed")
				}
			case "server_token":
				if currentPassword != "" || !config.ValidOperatorToken(serverToken) {
					return errors.New("reauthentication failed")
				}
				digest := sha256.Sum256([]byte(serverToken))
				if subtle.ConstantTimeCompare(digest[:], s.operatorHashSnapshot()) != 1 {
					return errors.New("reauthentication failed")
				}
			default:
				return service.ErrInvalidWebSession
			}
			if admin.TOTPEnabled {
				secret, err := totpService.GetTOTPSecretFor("admin", admin.ID)
				if passkeyAuth || err != nil || !totpService.VerifyTOTPCode(secret, totpCode) {
					return errors.New("reauthentication failed")
				}
			} else {
				hasPasskeys, err := webauthnSvc.HasCredentials("admin:" + strconv.FormatInt(admin.ID, 10))
				if err != nil || (hasPasskeys && (totpCode != "" || verifyPasskey() != nil)) || (!hasPasskeys && (totpCode != "" || passkeyAuth)) {
					return errors.New("reauthentication failed")
				}
			}
		}
		clusterService := service.NewClusterService(s.store)
		if remove {
			return clusterService.RemoveClusterAPIKey(ctx)
		}
		return clusterService.SetClusterAPIKey(ctx, key)
	})
	adminHandler.SetRootHealthAliasUpdateCallback(s.rootHealthAlias.Store)
	adminHandler.SetBlocklistManager(s.blocklists)
	adminHandler.SetGeoIPService(s.geoip)
	adminHandler.SetWebHeadersConfig(s.config.Web.Headers)
	adminHandler.SetBillingService(billingService)
	adminHandler.SetRestartCallback(s.RequestRestart)
	adminHandler.SetRestartRequiredCallback(func(keys []string) { s.setRestartRequiredKeys(keys...) })
	adminHandler.SetClusterRemovalGate(s.gateClusterRemoval)
	adminHandler.SetRestartSupport(svcmgr.RestartsAfterExit75())
	adminHandler.SetUpdateRestartCallback(s.RequestUpdateRestart)
	adminHandler.SetServerSSLRenewer(func(ctx context.Context, domain string) (time.Time, error) {
		if s.config.Server.SSL.LetsEncrypt.Challenge == "dns-01" {
			certificate, err := s.serverDNSCertificate(ctx, domain, true)
			if err != nil {
				return time.Time{}, err
			}
			if certificate.Leaf == nil {
				return time.Time{}, errors.New("issued DNS certificate has no parsed leaf")
			}
			return certificate.Leaf.NotAfter, nil
		}
		if s.acmeManager == nil {
			return time.Time{}, errors.New("ACME manager unavailable")
		}
		certificate, err := s.serverACMECertificate(ctx, domain)
		if err != nil {
			return time.Time{}, err
		}
		if certificate.Leaf == nil {
			return time.Time{}, errors.New("ACME certificate has no parsed leaf")
		}
		return certificate.Leaf.NotAfter, nil
	})
	adminHandler.SetRateLimitUpdateCallback(rateLimiter.SetPolicy)
	adminHandler.SetTrustedProxyUpdateCallback(func(trusted config.TrustedProxiesConfig) {
		s.trustedProxies.UpdateAdditional(trusted.Additional)
		s.trustedProxies.UpdateClientIPHeader(trusted.ClientIPHeader)
	})
	adminHandler.SetRenderer(s.renderer)
	adminHandler.SetNotificationService(notificationService)
	adminHandler.SetWebhookDispatcher(s.webhookDispatcher)
	adminHandler.SetEmailService(emailService)
	adminHandler.SetPGPManager(s.pgpManager)
	adminHandler.SetWebAuthnService(webauthnSvc)
	adminHandler.SetAdminTOTPServices(totpService, qrService)
	adminHandler.SetI2PManager(func() *i2psvc.Manager { return s.i2pManager })
	federationHandler := handler.NewFederationHandler(federationService, urlService, s.config, s.renderer, adminHandler)
	adminHandler.SetWellKnownPreviewFunc(func(r *http.Request, name string) ([]byte, string, error) {
		var render func(http.ResponseWriter, *http.Request)
		switch name {
		case "robots.txt":
			render = s.robotsTxt
		case "security.txt":
			render = s.wellKnownSecurityTxt
		case "llms.txt":
			render = s.llmsTxt
		case "pgp-key.asc":
			render = s.wellKnownPGPKey
		case "change-password":
			render = s.wellKnownChangePassword
		case "acme-challenge":
			render = s.wellKnownACMEChallenge
		case "caslink":
			render = federationHandler.WellKnown
		default:
			return nil, "", handler.ErrWellKnownEntryUnavailable
		}
		previewRequest := r.Clone(r.Context())
		previewRequest.Method = http.MethodGet
		previewRequest.URL.Path = "/.well-known/" + name
		if name == "robots.txt" {
			previewRequest.URL.Path = "/robots.txt"
		}
		recorder := httptest.NewRecorder()
		render(recorder, previewRequest)
		if recorder.Code == http.StatusNotFound {
			return nil, "", handler.ErrWellKnownEntryUnavailable
		}
		return recorder.Body.Bytes(), recorder.Header().Get("Content-Type"), nil
	})
	s.scheduler.SetFederationSync(func(ctx context.Context) error {
		return federationService.SyncAll(ctx, s.config.Server.APIBasePath())
	})
	if billingService != nil {
		s.scheduler.SetBillingTask(billingService.RunScheduled)
	}
	setupHandler := handler.NewSetupHandler(authService, s.config, s.Version)
	setupHandler.SetConfigDir(s.configDir)
	var recoveryClusterService *service.ClusterService
	if s.store != nil && s.store.ClusterEnabled() {
		recoveryClusterService = service.NewClusterService(s.store)
	}
	setupAPI := handler.NewSetupAPIHandler(authService, tokenService, s.config, s.configDir)
	setupAPI.SetAdminHandler(adminHandler)
	setupAPI.SetStore(s.store)
	setupHandler.SetSetupAPI(setupAPI)
	oidcHandler := initializeOptionalOIDCHandler(authService, s.config, s.renderer)
	if oidcHandler != nil {
		oidcHandler.SetConfigDir(s.configDir)
		oidcHandler.SetPasskeysEnabled(webauthnSvc != nil)
		oidcHandler.SetTokenService(tokenService)
		oidcHandler.SetNotificationService(notificationService)
		oidcHandler.ValidateSAMLProviders()
		oidcHandler.SetEmailService(emailService)
		oidcHandler.SetLoginLocationLookup(urlService.LookupLocation)
		oidcHandler.SetAuditService(auditService)
	}
	authUserHandler := handler.NewAuthUserHandler(authService, inviteService, s.renderer, s.config)
	if oidcHandler != nil {
		authUserHandler.SetOIDCRPLogout(oidcHandler.RPLogoutRedirect)
	}
	authUserHandler.SetPasskeysEnabled(webauthnSvc != nil)
	authUserHandler.SetAdminHandler(adminHandler)
	authUserHandler.SetOperatorTokenHashSource(s.operatorHashSnapshot)
	authUserHandler.SetTokenService(tokenService)
	authUserHandler.SetNotificationService(notificationService)
	authUserHandler.SetEmailService(emailService)
	authUserHandler.SetLoginLocationLookup(urlService.LookupLocation)
	twoFactorHandler := handler.NewTwoFactorHandler(authService, totpService, tokenService, s.config, webauthnSvc, s.renderer)
	twoFactorHandler.SetAdminHandler(adminHandler)
	twoFactorHandler.SetNotificationService(notificationService)
	twoFactorHandler.SetEmailService(emailService)
	twoFactorHandler.SetLoginLocationLookup(urlService.LookupLocation)
	passwordHandler := handler.NewPasswordHandler(authService, emailService, s.renderer, s.config)
	passwordHandler.SetAuditService(auditService)
	userHandler := handler.NewUserHandler(authService, tokenService, urlService, s.renderer, s.config)
	userHandler.SetEmailService(emailService)
	userDataService := service.NewUserDataService(s.store)
	s.userDataService = userDataService
	userDataService.SetAuditService(auditService)
	userDataService.SetBillingService(billingService)
	s.scheduler.SetPrivacyRequestWorker(userDataService.ProcessNextPrivacyRequest)
	s.scheduler.SetPrivacyRequestCleanup(userDataService.DailyCleanup)
	s.scheduler.SetOrganizationPurge(orgService.PurgeDeletedOrganizations)
	userDataService.ConfigureProfileAssetDirectory(filepath.Join(s.dataDir, "uploads", "avatars"))
	if exportKey, keyErr := appcrypto.DecodeKey(s.config.Server.Security.RuntimeEncryptionKey()); keyErr == nil && s.dataDir != "" {
		userDataService.ConfigureExportStorage(filepath.Join(s.dataDir, "privacy", "exports"), exportKey)
	}
	userHandler.SetNotificationService(notificationService)
	userHandler.SetConsentServices(service.NewUserConsentService(s.store, auditService), auditService)
	userHandler.SetUserDataServices(userDataService, totpService, webauthnSvc)
	userHandler.SetBillingService(billingService)
	userHandler.SetOrgService(orgService)
	orgHandler := handler.NewOrgHandler(orgService, authService, inviteService, s.renderer, s.config)
	orgHandler.SetTokenService(tokenService)
	orgHandler.SetNotificationService(notificationService)
	orgHandler.SetEmailService(emailService)
	orgHandler.SetOrganizationEmailVerifier(emailService)
	orgHandler.SetOrgAuditService(service.NewOrgAuditService(s.store))
	orgHandler.SetURLServices(urlService, analyticsService)
	domainHandler := handler.NewDomainHandler(domainService, authService, orgService, auditService)
	domainHandler.SetPageRenderer(s.renderer, s.config)
	pagesHandler := handler.NewPagesHandler(s.config, s.renderer, s.Version, s.BuildDate, s.OfficialSite, func() *apktor.TorManager { return s.torManager })
	adminHandler.SetHealthStatusProvider(s.currentHealthStatus)
	pagesHandler.SetHealthStatusProvider(s.currentHealthStatus)
	s.maintenancePages = pagesHandler
	adminHandler.SetRootSecretRotationSetup(func(rotation *service.RootSecretRotationService) {
		rotation.SetEncryptionKeyChangeHook(func(ctx context.Context, previous, next []byte, version int) error {
			if err := userDataService.ReencryptExports(ctx, previous, next); err != nil {
				return err
			}
			if err := totpService.SetEncryptionKey(next, version); err != nil {
				return err
			}
			if billingService != nil {
				if err := billingService.SetEncryptionKey(next); err != nil {
					return err
				}
			}
			if err := domainService.SetEncryptionKey(next, version); err != nil {
				return err
			}
			rotatedAt, found, err := config.GetSecretValue(s.configDir, "security.encryption_key_rotated_at")
			if err != nil || !found {
				return errors.Join(errors.New("reload encryption key rotation time"), err)
			}
			if s.dataDir != "" {
				userDataService.ConfigureExportStorage(filepath.Join(s.dataDir, "privacy", "exports"), next)
			}
			encodedNext := base64.StdEncoding.EncodeToString(next)
			s.configReloadMu.Lock()
			s.config.Server.Security.EncryptionKey = encodedNext
			s.config.Server.Security.EncryptionKeyVersion = version
			s.config.Server.Security.EncryptionKeyRotatedAt = rotatedAt
			s.config.Server.Security.SetRuntimeEncryptionKey(encodedNext, version)
			s.initialConfig.Server.Security.EncryptionKey = encodedNext
			s.initialConfig.Server.Security.EncryptionKeyVersion = version
			s.initialConfig.Server.Security.EncryptionKeyRotatedAt = rotatedAt
			if s.lastReloadConfig != nil {
				s.lastReloadConfig.Server.Security.EncryptionKey = encodedNext
				s.lastReloadConfig.Server.Security.EncryptionKeyVersion = version
				s.lastReloadConfig.Server.Security.EncryptionKeyRotatedAt = rotatedAt
				s.lastReloadConfig.Server.Security.SetRuntimeEncryptionKey(encodedNext, version)
			}
			s.configReloadMu.Unlock()
			return nil
		})
	})
	s.homePage = pagesHandler.Home
	errorPages = pagesHandler
	hubPageRegistries, err := handler.RegisteredHubPageRegistries(s.config)
	if err != nil {
		return fmt.Errorf("initialize Help and Preferences page registries: %w", err)
	}
	pageRegistry := s.routeRegistry.PageRegistry()
	for _, page := range handler.HubRootPageMetadata() {
		if err := pageRegistry.Add(page); err != nil {
			return fmt.Errorf("register hub root page %s: %w", page.Path, err)
		}
	}
	for _, page := range handler.PublicPageMetadata(s.config) {
		if err := pageRegistry.Add(page); err != nil {
			return fmt.Errorf("register public page %s: %w", page.Path, err)
		}
	}
	for _, page := range handler.AuthPageMetadata(s.config, true) {
		if err := pageRegistry.Add(page); err != nil {
			return fmt.Errorf("register authentication page %s: %w", page.Path, err)
		}
	}
	for _, page := range handler.AdminPageMetadata(s.config, adminPath) {
		if err := pageRegistry.Add(page); err != nil {
			return fmt.Errorf("register admin page %s: %w", page.Path, err)
		}
	}
	for _, page := range handler.AccountPageMetadata(s.config) {
		if err := pageRegistry.Add(page); err != nil {
			return fmt.Errorf("register account page %s: %w", page.Path, err)
		}
	}
	if err := pageRegistry.Compose(hubPageRegistries...); err != nil {
		return fmt.Errorf("compose Help and Preferences page registries: %w", err)
	}
	mcpHelpHandler := handler.NewMCPHelpHandler(s.config, s.renderer, s.router)
	mcpHelpHandler.SetOverlayManagers(func() *apktor.TorManager { return s.torManager }, func() *i2psvc.Manager { return s.i2pManager })
	pagesHandler.SetI2PManager(func() *i2psvc.Manager { return s.i2pManager })
	pagesHandler.SetContactRouteExists(func(path string) bool {
		return s.router.Match(chi.NewRouteContext(), http.MethodGet, path)
	})
	currentInstallationSecret, previousInstallationSecret, previousInstallationSecretUntil := s.installationSecretsSnapshot()
	pagesHandler.SetSecurityStorage(s.store, currentInstallationSecret)
	pagesHandler.SetPreviousInstallationSecret(previousInstallationSecret, previousInstallationSecretUntil)
	pagesHandler.SetSecurityLogger(s.log)
	pagesHandler.SetNotificationService(notificationService)
	pagesHandler.SetPGPManager(s.pgpManager)
	pagesHandler.SetEmailService(emailService)
	pagesHandler.SetWebhookDispatcher(s.webhookDispatcher)
	// Custom domain resolution (PART 36) runs after original-peer trust has
	// been recorded and before routes are mounted. It rejects unknown hosts,
	// renders inactive-domain status, and carries accepted hosts into URL
	// generation.
	s.router.Use(CustomDomainMiddleware(domainService, s.config))
	s.registerDebugRoutes(s.router, pagesHandler)

	// Static assets (CSS, JS, PWA manifest, service worker)
	s.router.Get("/static/css/runtime.css", runtimeCSSHandler(s.config))
	s.router.Get("/static/css/swagger-theme.css", generatedCSSHandler(appswagger.GeneratedThemeCSS))
	s.router.Get("/static/css/graphql-theme.css", generatedCSSHandler(graphql.GeneratedThemeCSS))
	s.router.Handle("/static/*", tmpl.StaticHandler())
	pwaName := s.config.Server.Branding.Title
	if pwaName == "" {
		pwaName = "Caslink"
	}
	pwaDescription := s.config.Server.Branding.Description
	if pwaDescription == "" {
		pwaDescription = "Self-hosted URL shortener"
	}
	s.router.Get("/manifest.json", tmpl.ManifestHandler(pwaName, pwaDescription, s.buildStamp(), s.config.Server.BaseURL).ServeHTTP)
	s.router.Get("/sw.js", tmpl.ServiceWorkerHandler(s.buildStamp(), pwaName, s.config.Server.BaseURL).ServeHTTP)

	// Well-known / health — no auth, no CSRF
	s.router.Get("/.well-known/caslink", federationHandler.WellKnown)
	// /server/healthz is always registered (PART 13). The bare-root /healthz
	// alias is opt-in via healthz.root_alias; when enabled it mounts
	// the same handler directly (never a redirect to /server/healthz).
	healthMetadata := handler.HealthMetadata{
		Project: handler.ProjectInfo{
			Name:        s.config.Server.Branding.Title,
			Tagline:     s.config.Server.Branding.Tagline,
			Description: s.config.Server.Branding.Description,
		},
		Features: handler.FeaturesInfo{
			GeoIP:         "active",
			CustomSlugs:   s.config.Caslink.URL.AllowCustomCodes,
			Analytics:     s.config.Caslink.Analytics.Enabled,
			MultiUser:     true,
			Organizations: s.config.Server.Orgs.Enabled,
			CustomDomains: s.config.Server.Features.CustomDomains.Enabled,
			Billing:       s.config.Server.Features.Billing.Enabled,
			Federation:    s.config.Server.Features.Federation.Enabled,
		},
		Cluster: func(ctx context.Context) handler.ClusterInfo {
			return handler.HealthClusterSnapshot(ctx, s.store, s.configDir, s.clusterHeartbeatOK.Load())
		},
		CheckOrder: func() []string {
			order := make([]string, 0)
			if s.geoip != nil {
				order = append(order, s.geoip.HealthCheckOrder()...)
			}
			if s.scheduler != nil {
				order = append(order, s.scheduler.DataHealthCheckOrder()...)
			}
			if s.blocklists != nil {
				order = append(order, s.blocklists.HealthCheckOrder()...)
			}
			if s.store != nil {
				order = append(order, s.store.ReplicationHealthCheckOrder()...)
			}
			return order
		},
	}
	healthAPI, refreshHealthAPI := handler.APIHealthHandlerWithMetadataAndRefresh(s.Version, s.CommitID, s.BuildDate, s.mode.String(), s.store, func() *apktor.TorManager { return s.torManager }, func() *i2psvc.Manager { return s.i2pManager }, s.config.Server.I2P.Enabled, s.config.Server.I2P.Expose, s.config.Server.Tor.Expose, func() (reqTotal, reqs24h, activeConn int64) {
		reqTotal = atomic.LoadInt64(&s.reqTotal)
		activeConn = atomic.LoadInt64(&s.activeConn)
		for i := range s.reqWindow {
			reqs24h += atomic.LoadInt64(&s.reqWindow[i])
		}
		return
	}, s.blocklists.HealthChecks, s.degradedReasonsSnapshot, s.restartRequiredKeysSnapshot, healthMetadata, func() map[string]string { return s.geoip.HealthChecks(time.Now()) }, s.scheduler.DataHealthChecks, s.store.ReplicationHealthChecks)
	s.healthAPI = healthAPI
	s.scheduler.SetHealthProbe(refreshHealthAPI)
	healthFrontend := handler.HealthFrontendHandler(pagesHandler, healthAPI, handler.HealthHandler(s.Version, s.CommitID, s.BuildDate, s.mode.String(), pagesHandler))
	s.router.Get("/server/healthz", healthFrontend)
	s.router.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if !s.rootHealthAlias.Load() {
			http.NotFound(w, r)
			return
		}
		healthFrontend.ServeHTTP(w, r)
	})

	// Swagger/OpenAPI documentation per spec PART 14 + IDEA.md:
	// web UI at /server/docs/swagger; JSON spec at canonical + alias paths.
	// Vendor assets (swagger-ui-bundle.js, swagger-ui.css) are embedded in the binary.
	s.router.Get("/server/docs/swagger", handler.SwaggerConsole(s.renderer, s.config, s.Version))
	s.router.Handle("/server/docs/swagger/static/*", appswagger.StaticHandler())
	s.router.Get("/api/swagger", appswagger.SpecHandlerWithRoutes(s.Version, s.config.Server.APIBasePath(), s.config.Server.AdminPath, s.router, s.config))

	// Metrics routes remain internal and share the same service dispatcher.
	if s.config.Server.Metrics.Enabled {
		mountMetricsRoutes(s.router, "/server/metrics", s.metricsHandler)
		mountMetricsRoutes(s.router, "/api/metrics", s.metricsHandler)
		if s.config.Server.Metrics.Root.Enabled {
			mountMetricsRoutes(s.router, "/metrics", s.metricsHandler)
		}
	}

	// Well-known routes per spec PART 11 / RFC 9116
	s.router.Get("/.well-known/security.txt", s.wellKnownSecurityTxt)
	s.router.Get("/.well-known/llms.txt", s.llmsTxt)
	s.router.Get("/llms.txt", s.llmsTxt)
	s.router.Get("/.well-known/pgp-key.asc", s.wellKnownPGPKey)
	s.router.Get("/.well-known/change-password", s.wellKnownChangePassword)
	if s.config.Server.SSL.LetsEncrypt.Enabled {
		s.router.Get("/.well-known/acme-challenge/{token}", s.wellKnownACMEChallenge)
	}

	// GraphQL API per AI.md PART 14.
	// The server-rendered console embeds GraphiQL for browsers and a GET
	// endpoint form for text browsers; query execution uses the public API.
	graphqlConsole := handler.GraphQLConsole(s.renderer, s.config, s.Version)
	s.router.With(SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders)).Get("/server/docs/graphql", graphqlConsole)
	// Unversioned alias — mounts the SAME handler as the versioned canonical
	// route below, never a redirect (per PART 14 Route Migration Rule).
	s.router.Get("/api/graphql", graphql.QueryHandler(graphqlResolver))
	s.router.Post("/api/graphql", graphql.QueryHandler(graphqlResolver))

	// Auth routes — /server/auth/* per spec PART 17
	s.router.Route("/server/auth", func(r chi.Router) {
		r.Use(SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders))
		r.Use(RateLimitMiddleware(rateLimiter))
		r.Use(CSRFMiddlewareWithSecrets(s.config.Server.APIBasePath(), s.config, s.store, s.log))

		r.Get("/login", authUserHandler.LoginPage)
		r.Get("/passkey", authUserHandler.LoginPage)
		r.Post("/login", authUserHandler.Login)
		r.Get("/password/change-required", authUserHandler.ChangeRequiredPasswordPage)
		r.Post("/password/change-required", authUserHandler.ChangeRequiredPassword)
		r.Post("/logout", authUserHandler.Logout)
		r.Get("/saml/{provider}/metadata", adminHandler.SAMLMetadata)
		r.Get("/register", authUserHandler.RegisterPage)
		r.Post("/register", authUserHandler.Register)
		r.Get("/invite/user/{token}", authUserHandler.UserInvitePage)
		r.Post("/invite/user/{token}", authUserHandler.CompleteUserInviteWeb)
		r.Get("/verify/{token}", authUserHandler.VerifyUserEmail)
		r.Post("/verify/{token}", authUserHandler.VerifyUserEmail)
		r.Get("/activate/{token}", authUserHandler.UserActivationPage)
		r.Post("/activate/{token}", authUserHandler.CompleteUserActivationWeb)
		r.Get("/invite/server/{token}", authUserHandler.AdminInvitePage)
		r.Post("/invite/server/{token}", authUserHandler.AdminInvitePage)
		if oidcHandler == nil {
			unavailable := externalAuthUnavailableHandler
			r.Get("/saml", unavailable)
			r.Get("/saml/{provider}", unavailable)
			r.Post("/saml/{provider}/acs", unavailable)
			r.Get("/saml/{provider}/slo", unavailable)
			r.Get("/saml/{provider}/slo/callback", unavailable)
			r.Post("/saml/{provider}/slo/callback", unavailable)
			r.Get("/oidc/{provider}", unavailable)
			r.Get("/oidc/{provider}/callback", unavailable)
			r.Post("/oidc/{provider}/backchannel-logout", unavailable)
			r.Get("/ldap", unavailable)
			r.Get("/ldap/{provider}", unavailable)
			r.Post("/ldap/{provider}", unavailable)
			r.Get("/external/username", unavailable)
			r.Post("/external/username", unavailable)
		} else {
			r.Get("/saml", oidcHandler.SAMLChooser)
			r.Get("/saml/{provider}", oidcHandler.SAMLBegin)
			r.Post("/saml/{provider}/acs", oidcHandler.SAMLACS)
			r.Get("/saml/{provider}/slo", oidcHandler.SAMLLogout)
			r.Get("/saml/{provider}/slo/callback", oidcHandler.SAMLLogoutCallback)
			r.Post("/saml/{provider}/slo/callback", oidcHandler.SAMLLogoutCallback)
			r.Get("/oidc/{provider}", oidcHandler.Begin)
			r.Get("/oidc/{provider}/callback", oidcHandler.Callback)
			r.Post("/oidc/{provider}/backchannel-logout", oidcHandler.BackchannelLogout)
			r.Get("/ldap", oidcHandler.LDAPChooser)
			r.Get("/ldap/{provider}", oidcHandler.LDAPLogin)
			r.Post("/ldap/{provider}", oidcHandler.LDAPLogin)
			r.Get("/external/username", oidcHandler.ExternalUsername)
			r.Post("/external/username", oidcHandler.ExternalUsername)
		}

		// Password reset per spec PART 23 / PART 26
		r.Get("/password/forgot", passwordHandler.ForgotPasswordPage)
		r.Post("/password/forgot", passwordHandler.ForgotPassword)
		r.Get("/username/forgot", passwordHandler.ForgotUsernamePage)
		r.Post("/username/forgot", passwordHandler.ForgotUsername)
		r.Get("/password/reset/{token}", passwordHandler.ResetPasswordPage)
		r.Post("/password/reset/{token}", passwordHandler.ResetPassword)

		// 2FA verification per spec PART 23
		r.Get("/2fa", twoFactorHandler.VerifyPage)
		r.Post("/2fa", twoFactorHandler.Verify)
		r.Post("/recovery/use", twoFactorHandler.Recovery)
		r.Post("/passkey/challenge", twoFactorHandler.PasskeyChallenge)
		r.Post("/passkey/verify", twoFactorHandler.PasskeyVerify)
	})

	s.router.Method(http.MethodGet, "/uploads/avatars/{asset}", handler.AvatarFileHandler(s.dataDir, authService, orgService, tokenService))

	// User routes — /users/* per spec PART 17 (requires auth)
	s.router.Route("/users", func(r chi.Router) {
		r.Use(SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders))
		r.Use(UserAuthMiddleware(authService))
		r.Use(MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods }))
		r.Use(CSRFMiddlewareWithSecrets(s.config.Server.APIBasePath(), s.config, s.store, s.log))

		r.Get("/", userHandler.Profile)
		r.Get("/dashboard", userHandler.Dashboard)
		if billingService != nil {
			r.Post("/billing/account", userHandler.BillingAccountForm)
			r.Post("/billing/subscriptions", userHandler.BillingSubscribeForm)
			r.Post("/billing/subscriptions/{subscription_id}", userHandler.BillingSubscriptionPlanChangeForm)
			r.Post("/billing/subscriptions/{subscription_id}/cancel", userHandler.BillingCancelForm)
			r.Post("/billing/payment-methods/{method_id}/delete", userHandler.BillingPaymentMethodDeleteForm)
			r.Post("/billing/payment-methods/setup", userHandler.BillingPaymentMethodSetupForm)
			r.Get("/billing/invoices/{invoice_id}", userHandler.BillingInvoicePage)
			r.Get("/billing/invoices/{invoice_id}/export", userHandler.APIUserBillingInvoiceExport)
		}

		// Per-link management (stats, QR display, edit, delete) and bulk
		// import/export forms — PART 16 "link-management frontend beyond
		// create". Works fully without JavaScript.
		r.Get("/urls/{code}", urlHandler.WebURLManage)
		r.Post("/urls/{code}", urlHandler.WebURLManage)
		if s.config.Server.Features.Federation.Enabled {
			r.Post("/urls/{code}/federation", urlHandler.WebFederationPublish)
		}
		r.Get("/urls/bulk", userHandler.Bulk)
		r.Get("/urls/export", bulkHandler.Export)
		r.Post("/urls/import", bulkHandler.Import)

		r.Get("/settings/notifications", userHandler.NotificationPreferences)
		r.Post("/settings/notifications", userHandler.NotificationPreferences)
		r.Post("/notifications/clear", userHandler.Notifications)

		// Security sub-routes per spec PART 23
		userSecurityHandler := handler.NewUserSecurityHandler(authService, totpService, qrService, emailService, webauthnSvc, s.renderer, s.config)
		userSecurityHandler.SetMFARequirement(func() bool { return s.config.User.Auth.Require2FA })
		userSecurityHandler.SetMFAAllowed(func() bool { return s.config.User.Auth.Allow2FA })
		userSecurityHandler.SetNotificationService(notificationService)
		userSecurityHandler.SetAuditService(auditService)
		r.Get("/security/password", userSecurityHandler.Password)
		r.Post("/security/password", userSecurityHandler.Password)
		r.Get("/security/sessions", userSecurityHandler.Sessions)
		r.Post("/security/sessions/{session_id}/revoke", userSecurityHandler.Sessions)
		r.Get("/security/2fa", userSecurityHandler.TwoFactor)
		r.Post("/security/2fa/start", userSecurityHandler.TwoFactor)
		r.Post("/security/2fa/verify", userSecurityHandler.TwoFactor)
		r.Post("/security/2fa/disable", userSecurityHandler.TwoFactor)
		r.Get("/security/passkeys", userSecurityHandler.Passkeys)
		r.Post("/security/passkeys/{passkey_id}/revoke", userSecurityHandler.Passkeys)
		r.Get("/security/recovery", userSecurityHandler.Recovery)
		r.Post("/security/recovery/regenerate", userSecurityHandler.Recovery)
		r.Post("/security/recovery-keys/ack", userSecurityHandler.RecoveryConfirm)

		r.Post("/security/passkeys/registration/start", userSecurityHandler.APIStartPasskeyRegistration)
		r.Post("/security/passkeys/registration/complete", userSecurityHandler.APICompletePasskeyRegistration)

		// Custom-domain forms stay under /users/domains; JSON operations use
		// the separate versioned API prefix.
		r.Get("/domains/add", domainHandler.UserDomainAddPage)
		r.Post("/domains/add", domainHandler.UserDomainAddPage)
		r.Post("/domains/{domain}/subdomains", domainHandler.UserDomainSubdomainsAction)
		r.Post("/domains/{domain}/web", domainHandler.UserDomainWebAction)
		r.Get("/domains/{domain}/dns", domainHandler.UserDomainDNSPage)
		r.Get("/domains/{domain}/ssl", domainHandler.UserDomainSSLPage)
		r.Post("/domains/{domain}/ssl", domainHandler.UserDomainSSLPage)
		r.Post("/domains/{domain}/ssl/renew", domainHandler.UserDomainSSLPage)
		r.Post("/domains/{domain}/verify", domainHandler.UserDomainVerifyPage)
		r.Get("/domains/{domain}/delete", domainHandler.UserDomainDeletePage)
		r.Post("/domains/{domain}/delete", domainHandler.UserDomainDeletePage)
		r.Get("/domains/{domain}", domainHandler.UserDomainDetailPage)
	})
	// Register public profiles after static user routes so names such as
	// "tokens" resolve to the authenticated token-management page.
	userPageMiddleware := []func(http.Handler) http.Handler{
		SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders),
		UserAuthMiddleware(authService),
		MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods }),
		CSRFMiddlewareWithSecrets(s.config.Server.APIBasePath(), s.config, s.store, s.log),
	}
	deletionStatusMiddleware := []func(http.Handler) http.Handler{
		SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders),
		CSRFMiddlewareWithSecrets(s.config.Server.APIBasePath(), s.config, s.store, s.log),
	}
	s.router.With(userPageMiddleware...).Get("/users/dashboard", userHandler.Dashboard)
	if billingService != nil {
		s.router.With(userPageMiddleware...).Get("/users/billing", userHandler.BillingPage)
	}
	s.router.With(userPageMiddleware...).Get("/users/profile", userHandler.Profile)
	s.router.With(userPageMiddleware...).Get("/users/settings/email", userHandler.EmailSettings)
	s.router.With(userPageMiddleware...).Post("/users/settings/email/account", userHandler.ChangeAccountEmail)
	s.router.With(userPageMiddleware...).Post("/users/settings/email/notification", userHandler.ChangeNotificationEmail)
	s.router.With(userPageMiddleware...).Post("/users/settings/email/notification/remove", userHandler.RemoveNotificationEmail)
	s.router.With(userPageMiddleware...).Post("/users/settings/email/use-account", userHandler.UseAccountEmail)
	s.router.With(userPageMiddleware...).Get("/users/consents", userHandler.ConsentSettings)
	s.router.With(userPageMiddleware...).Post("/users/consents", userHandler.ConsentSettings)
	s.router.With(userPageMiddleware...).Get("/users/data/export", userHandler.UserDataExportPage)
	s.router.With(userPageMiddleware...).Post("/users/data/export", userHandler.UserDataExportPage)
	s.router.With(userPageMiddleware...).Get("/users/data/requests/{request_id}", userHandler.UserDataRequestStatusPage)
	s.router.With(userPageMiddleware...).Get("/users/data/export/{export_id}", userHandler.APIDownloadUserDataExport)
	s.router.With(userPageMiddleware...).Post("/users/data/delete", userHandler.UserDataDeletionPageAction)
	s.router.With(userPageMiddleware...).Post("/users/data/delete/{request_id}/cancel", userHandler.UserDataDeletionCancelPageAction)
	s.router.With(deletionStatusMiddleware...).Get("/users/data/requests/{request_id}/status", userHandler.UserDataDeletionStatus)
	s.router.With(deletionStatusMiddleware...).Post("/users/data/requests/{request_id}/status", userHandler.UserDataDeletionStatus)
	s.router.With(userPageMiddleware...).Get("/users/settings", userHandler.Settings)
	s.router.With(userPageMiddleware...).Post("/users/settings", userHandler.Settings)
	s.router.With(userPageMiddleware...).Get("/users/settings/appearance", userHandler.AppearanceSettings)
	s.router.With(userPageMiddleware...).Post("/users/settings/appearance", userHandler.AppearanceSettings)
	s.router.With(userPageMiddleware...).Get("/users/settings/privacy", userHandler.PrivacySettings)
	s.router.With(userPageMiddleware...).Post("/users/settings/privacy", userHandler.PrivacySettings)
	s.router.With(userPageMiddleware...).Get("/users/notifications", userHandler.Notifications)
	s.router.With(userPageMiddleware...).Get("/users/notifications/ws", userHandler.UserNotificationWebSocket)
	s.router.With(userPageMiddleware...).Post("/users/notifications/read-all", userHandler.MarkAllNotificationsRead)
	s.router.With(userPageMiddleware...).Post("/users/notifications/{notification_id}/read", userHandler.MarkNotificationRead)
	s.router.With(userPageMiddleware...).Get("/users/security", userHandler.Security)
	s.router.With(userPageMiddleware...).Get("/users/domains", domainHandler.UserDomainsPage)
	s.router.With(userPageMiddleware...).Get("/users/tokens", userHandler.Tokens)
	s.router.With(userPageMiddleware...).Post("/users/tokens", userHandler.Tokens)
	s.router.With(userPageMiddleware...).Post("/users/tokens/{token_id}/delete", userHandler.DeleteTokenPageAction)
	s.router.With(userPageMiddleware...).Post("/users/tokens/{token_id}/rotate", userHandler.RotateTokenPageAction)
	s.router.Get("/users/{username}", userHandler.PublicProfile)

	// Organization routes — /orgs/* per spec PART 17 (requires auth)
	orgWebMiddleware := []func(http.Handler) http.Handler{
		SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders),
		UserAuthMiddleware(authService),
		MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods }),
		CSRFMiddlewareWithSecrets(s.config.Server.APIBasePath(), s.config, s.store, s.log),
	}
	s.router.With(orgWebMiddleware...).Get("/orgs", orgHandler.ListOrgs)
	s.router.With(orgWebMiddleware...).Get("/orgs/new", orgHandler.CreateOrgPage)
	s.router.With(orgWebMiddleware...).Post("/orgs/new", orgHandler.CreateOrg)
	s.router.With(orgWebMiddleware...).Get("/orgs/invite/accept/{token}", orgHandler.OrgAcceptInvite)
	s.router.With(orgWebMiddleware...).Post("/orgs/invite/accept/{token}", orgHandler.OrgAcceptInviteAction)
	s.router.With(orgWebMiddleware...).Get("/orgs/{slug}/email", orgHandler.OrgEmailPage)
	s.router.With(orgWebMiddleware...).Post("/orgs/{slug}/email", orgHandler.OrgEmailAction)
	s.router.With(orgWebMiddleware...).Post("/orgs/{slug}/email/preferences", orgHandler.OrgEmailPreferencesAction)
	orgEmailVerifyMiddleware := []func(http.Handler) http.Handler{
		SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders),
		CSRFMiddlewareWithSecrets(s.config.Server.APIBasePath(), s.config, s.store, s.log),
	}
	s.router.With(orgEmailVerifyMiddleware...).Get("/orgs/{slug}/email/verify/{token}", orgHandler.OrgEmailVerify)
	s.router.With(orgEmailVerifyMiddleware...).Post("/orgs/{slug}/email/verify/{token}", orgHandler.OrgEmailVerify)
	s.router.With(orgWebMiddleware...).With(OrgMemberMiddleware(orgService)).Get("/orgs/{slug}", orgHandler.OrgDashboard)
	orgMemberPage := s.router.With(orgWebMiddleware...).With(OrgMemberMiddleware(orgService))
	orgMemberPage.Post("/orgs/{slug}/urls", urlHandler.WebCreateOrgURL)
	orgMemberPage.Get("/orgs/{slug}/settings", orgHandler.OrgSettings)
	orgMemberPage.Post("/orgs/{slug}/settings", orgHandler.OrgSettingsSave)
	orgMemberPage.Post("/orgs/{slug}/delete", orgHandler.OrgDeleteAction)
	orgMemberPage.Post("/orgs/{slug}/avatar", orgHandler.OrgAvatarAction)
	orgMemberPage.Post("/orgs/{slug}/avatar/reset", orgHandler.OrgAvatarResetAction)
	orgMemberPage.Get("/orgs/{slug}/tokens", orgHandler.OrgTokensPage)
	orgMemberPage.Post("/orgs/{slug}/tokens", orgHandler.OrgTokensPage)
	orgMemberPage.Post("/orgs/{slug}/tokens/{tokenID}/revoke", orgHandler.OrgTokenRevokeAction)
	orgMemberPage.Post("/orgs/{slug}/tokens/{tokenID}/rotate", orgHandler.OrgTokenRotateAction)
	orgMemberPage.Get("/orgs/{slug}/members", orgHandler.OrgMembers)
	orgMemberPage.Get("/orgs/{slug}/security", orgHandler.OrgSecurityPage)
	orgMemberPage.Get("/orgs/{slug}/security/sessions", orgHandler.OrgSessionsPage)
	orgMemberPage.Post("/orgs/{slug}/security/sessions/{session_id}/revoke", orgHandler.OrgRevokeSessionAction)
	orgMemberPage.Post("/orgs/{slug}/security/sessions/{session_id}/revoke", orgHandler.OrgRevokeSessionAction)
	orgMemberPage.Post("/orgs/{slug}/members", orgHandler.OrgMembersAction)
	orgMemberPage.Post("/orgs/{slug}/members/{memberID}/role", orgHandler.OrgMemberRoleAction)
	orgMemberPage.Post("/orgs/{slug}/members/{memberID}/remove", orgHandler.OrgMemberRemoveAction)
	orgMemberPage.Get("/orgs/{slug}/members/invite", orgHandler.OrgMemberInvitePage)
	orgMemberPage.Post("/orgs/{slug}/invites", orgHandler.OrgMemberInviteAction)
	orgMemberPage.Post("/orgs/{slug}/members/leave", orgHandler.OrgMemberLeaveAction)
	orgMemberPage.Post("/orgs/{slug}/transfer", orgHandler.OrgTransferOwnershipAction)
	orgMemberPage.Get("/orgs/{slug}/security/audit", orgHandler.OrgAuditPage)
	orgMemberPage.Get("/orgs/{slug}/security/audit/export", orgHandler.OrgAuditPage)
	orgMemberPage.Get("/orgs/{slug}/security/audit/export/{id}", orgHandler.APIGetOrgAuditExport)
	orgMemberPage.Post("/orgs/{slug}/security/audit/export", orgHandler.OrgAuditExportForm)
	orgMemberPage.Post("/orgs/{slug}/security/audit/retention", orgHandler.OrgAuditRetentionForm)
	orgMemberPage.Get("/orgs/{slug}/domains", domainHandler.OrgDomainsPage)
	orgMemberPage.Get("/orgs/{slug}/domains/add", domainHandler.OrgDomainAddPage)
	orgMemberPage.Post("/orgs/{slug}/domains/add", domainHandler.OrgDomainAddPage)
	orgMemberPage.Post("/orgs/{slug}/domains/{domain}/subdomains", domainHandler.OrgDomainSubdomainsAction)
	orgMemberPage.Post("/orgs/{slug}/domains/{domain}/web", domainHandler.OrgDomainWebAction)
	orgMemberPage.Get("/orgs/{slug}/domains/{domain}/dns", domainHandler.OrgDomainDNSPage)
	orgMemberPage.Get("/orgs/{slug}/domains/{domain}/ssl", domainHandler.OrgDomainSSLPage)
	orgMemberPage.Post("/orgs/{slug}/domains/{domain}/ssl", domainHandler.OrgDomainSSLPage)
	orgMemberPage.Post("/orgs/{slug}/domains/{domain}/ssl/renew", domainHandler.OrgDomainSSLPage)
	orgMemberPage.Post("/orgs/{slug}/domains/{domain}/verify", domainHandler.OrgDomainVerifyPage)
	orgMemberPage.Get("/orgs/{slug}/domains/{domain}/delete", domainHandler.OrgDomainDeletePage)
	orgMemberPage.Post("/orgs/{slug}/domains/{domain}/delete", domainHandler.OrgDomainDeletePage)
	orgMemberPage.Get("/orgs/{slug}/domains/{domain}", domainHandler.OrgDomainDetailPage)

	// Public server information pages — /server/* per PART 16.
	// These routes are unauthenticated and serve About, Help, Privacy, Contact, Terms.
	s.router.Get("/server", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/server/about", http.StatusMovedPermanently)
	})
	publicPage := s.router.With(SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders), CSRFMiddlewareWithSecrets(s.config.Server.APIBasePath(), s.config, s.store, s.log))
	publicOfflinePage := s.router.With(offlinePublicPage(s.config), SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders), CSRFMiddlewareWithSecrets(s.config.Server.APIBasePath(), s.config, s.store, s.log))
	publicPage.Get("/server/tracking.js", pagesHandler.TrackingJS)
	publicOfflinePage.Get("/server/about", pagesHandler.About)
	publicOfflinePage.Get("/server/help", pagesHandler.Help)
	publicOfflinePage.Get("/server/help/mcp", mcpHelpHandler.Page)
	publicOfflinePage.Get("/server/terms", pagesHandler.Terms)
	publicPage.Get("/server/privacy", pagesHandler.Privacy)
	publicPage.Get("/server/security", pagesHandler.Security)
	publicPage.Get("/server/federation", federationHandler.Browse)
	publicPage.Get("/server/security/policy", pagesHandler.SecurityPolicy)
	publicPage.Get("/server/security/thanks", pagesHandler.SecurityThanks)
	publicPage.Get("/server/security/report/{tracking_id}", pagesHandler.SecurityReportStatus)
	publicPage.Get("/server/dpo", pagesHandler.DPO)
	s.router.Route("/server/preferences", func(r chi.Router) {
		r.Use(SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders))
		r.Use(CSRFMiddlewareWithSecrets(s.config.Server.APIBasePath(), s.config, s.store, s.log))
		r.Get("/", pagesHandler.Preferences)
		r.Post("/", pagesHandler.SavePreferences)
		r.Get("/sync", pagesHandler.PreferencesSync)
		r.Post("/sync", pagesHandler.PreferencesSyncPost)
		r.Get("/sync/import", pagesHandler.PreferencesSyncImport)
	})
	s.router.Route("/server/contact", func(r chi.Router) {
		r.Use(SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders))
		r.Use(CSRFMiddlewareWithSecrets(s.config.Server.APIBasePath(), s.config, s.store, s.log))
		r.Get("/", pagesHandler.Contact)
		r.Post("/", pagesHandler.ContactSubmit)
	})
	// Cookie-consent choices are public frontend forms and validate their
	// double-submit token just like the inline privacy preferences form.
	publicPage.Post("/server/consent", pagesHandler.Consent)
	publicPage.Post("/server/ccpa", pagesHandler.CCPA)
	publicPage.Post("/server/announcements/dismiss", adminHandler.DismissAnnouncement)

	// Server-admin management uses direct PART 17 section paths; the admin root is dashboard-only.
	s.router.Route("/server/"+adminPath, func(r chi.Router) {
		r.Use(SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders))
		r.Use(CSRFMiddlewareWithSecrets(s.config.Server.APIBasePath(), s.config, s.store, s.log))
		r.Get("/announcements", adminHandler.AdminAnnouncements)
		r.Post("/announcements", adminHandler.AdminAnnouncementsSave)
		r.Get("/federation", federationHandler.AdminPeersPage)
		r.Post("/federation/peers", federationHandler.AddPeerForm)
		r.Post("/federation/enabled", federationHandler.AdminEnableForm)
		r.Post("/federation/peer-action", federationHandler.PeerFormAction)
		r.Post("/federation/imported/purge", federationHandler.PurgeReceivedForm)

		// First-run setup is available without an admin session.
		r.Get("/setup", setupHandler.SetupPage)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/setup", setupHandler.Setup)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/setup/account", setupHandler.Setup)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/setup/token", setupHandler.Setup)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/setup/config", setupHandler.Setup)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/setup/security", setupHandler.Setup)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/setup/totp/setup", setupHandler.Setup)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/setup/totp/verify", setupHandler.Setup)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/setup/totp/recovery-keys/ack", setupHandler.Setup)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/setup/services", setupHandler.Setup)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/setup/complete", setupHandler.Setup)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/setup/recovery", setupHandler.Setup)

		// Authenticated admin routes (require admin_session cookie per spec PART 23)
		r.Group(func(ar chi.Router) {
			ar.Use(AdminAuthMiddlewareWithCluster(authService, adminPath, s.configDir, recoveryClusterService))
			ar.Use(MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods }))
			ar.Use(CSRFMiddlewareWithSecrets(s.config.Server.APIBasePath(), s.config, s.store, s.log))
			ar.Get("/", adminHandler.Dashboard)
			ar.Get("/admins", adminHandler.AdminServerAdmins)
			ar.Post("/admins/manage", adminHandler.AdminServerAdminManage)
			ar.Post("/admins/invite", adminHandler.AdminServerInvitePage)
			ar.Post("/admins/invites/{id}/revoke", adminHandler.AdminServerInviteRevoke)
			ar.Get("/users/roles", adminHandler.AdminRolesPage)
			ar.Post("/users/roles", adminHandler.AdminRolesPage)
			ar.Get("/users/roles/{id}", adminHandler.AdminRoleDetail)
			ar.Post("/users/roles/{id}", adminHandler.AdminRoleUpdate)
			ar.Post("/users/roles/{id}/delete", adminHandler.AdminRoleDelete)
			ar.Post("/moderation/users/{id}/sessions/revoke", adminHandler.ConfigModerationUserSessionsRevoke)
			ar.Post("/moderation/users/{id}/password-reset", adminHandler.ConfigModerationUserPasswordReset)
			ar.Post("/moderation/users/{id}/role", adminHandler.ConfigModerationUserRole)
			ar.Post("/moderation/users/{id}/2fa/disable", adminHandler.ConfigModerationUserDisableTOTP)
			if s.config.Server.Features.Billing.Enabled {
				ar.Get("/billing", adminHandler.BillingPage)
				ar.Get("/billing/plans", adminHandler.BillingPage)
				ar.Get("/billing/providers", adminHandler.BillingPage)
				ar.Get("/billing/invoices", adminHandler.BillingPage)
				ar.Get("/billing/tax-rates", adminHandler.BillingPage)
				ar.Get("/billing/webhooks", adminHandler.BillingPage)
				ar.Get("/billing/accounts", adminHandler.BillingPage)
				ar.Get("/billing/credit-notes", adminHandler.BillingPage)
				ar.Get("/billing/reports", adminHandler.BillingPage)
				ar.Get("/billing/payment-attempts/unknown", adminHandler.BillingPage)
				ar.Get("/billing/audit", adminHandler.BillingPage)
				ar.Post("/billing/plans", adminHandler.BillingPlanForm)
				ar.Post("/billing/plans/{plan_id}", adminHandler.BillingPlanUpdateForm)
				ar.Post("/billing/plans/{plan_id}/deactivate", adminHandler.BillingPlanDeactivateForm)
				ar.Post("/billing/providers/{provider_id}/credentials", adminHandler.BillingProviderCredentialsForm)
				ar.Post("/billing/providers/{provider_id}/test", adminHandler.BillingProviderTestForm)
				ar.Post("/billing/providers/{provider_id}/settings", adminHandler.BillingProviderSettingsForm)
				ar.Post("/billing/invoices/{invoice_id}/payments", adminHandler.BillingManualPaymentForm)
				ar.Post("/billing/credit-notes", adminHandler.BillingCreditNoteForm)
				ar.Post("/billing/payment-attempts/{attempt_id}/resolution", adminHandler.BillingUnknownAttemptForm)
				ar.Post("/billing/tax-providers/{provider_id}/credentials", adminHandler.BillingTaxProviderCredentialsForm)
				ar.Post("/billing/accounts/{account_id}/tax-id/verification", adminHandler.BillingTaxIDVerificationForm)
				ar.Post("/billing/tax-rates", adminHandler.BillingTaxRateForm)
			}
			ar.Get("/{admin_username}/profile", adminHandler.AdminSelfProfile)
			ar.Post("/{admin_username}/profile", adminHandler.AdminSelfProfile)
			ar.Post("/{admin_username}/profile/password", adminHandler.AdminSelfPassword)
			ar.Post("/{admin_username}/profile/token", adminHandler.AdminSelfToken)
			ar.Post("/{admin_username}/profile/token/existing", adminHandler.AdminSelfTokenExisting)
			ar.Get("/{admin_username}/profile/security", adminHandler.AdminSelfSecurity)
			ar.Get("/{admin_username}/profile/security/totp/setup", adminHandler.AdminSelfSecurity)
			ar.Get("/{admin_username}/profile/security/passkey/setup", adminHandler.AdminSelfSecurity)
			ar.Post("/{admin_username}/profile/security/totp/setup", adminHandler.AdminTOTPSetup)
			ar.Post("/{admin_username}/profile/security/totp/verify", adminHandler.AdminTOTPVerify)
			ar.Post("/{admin_username}/profile/security/totp/disable", adminHandler.AdminTOTPDisable)
			ar.Post("/{admin_username}/profile/security/totp/recovery-keys", adminHandler.AdminSelfRecoveryKeys)
			ar.Post("/{admin_username}/profile/security/reauthenticate/passkey/challenge", adminHandler.AdminSelfReauthenticationPasskeyChallenge)
			ar.Post("/{admin_username}/profile/security/passkey/setup", adminHandler.AdminPasskeySetup)
			ar.Post("/{admin_username}/profile/security/passkey/register", adminHandler.AdminPasskeyRegister)
			ar.Post("/{admin_username}/profile/security/recovery-keys/ack", adminHandler.AdminAcknowledgeRecoveryKeys)
			ar.Post("/{admin_username}/profile/security/sessions/{id}/revoke", adminHandler.AdminSelfRevokeSession)
			ar.Post("/{admin_username}/profile/security/passkey/{passkey_id}/rename", adminHandler.AdminPasskeyRename)
			ar.Post("/{admin_username}/profile/security/passkey/{passkey_id}/delete", adminHandler.AdminPasskeyRemove)
			ar.Get("/{admin_username}/preferences", adminHandler.AdminSelfPreferences)
			ar.Post("/{admin_username}/preferences", adminHandler.AdminSelfPreferences)
			ar.Get("/{admin_username}/notifications", adminHandler.AdminSelfNotificationHistory)
			ar.Get("/{admin_username}/notifications/ws", adminHandler.AdminNotificationWebSocket)
			ar.Post("/{admin_username}/notifications/clear", adminHandler.AdminSelfNotificationHistory)
			ar.Post("/{admin_username}/notifications/{notification_id}/read", adminHandler.AdminSelfNotificationHistory)
			ar.Post("/{admin_username}/notifications/read-all", adminHandler.AdminSelfNotificationHistory)
			ar.Get("/{admin_username}/notifications/preferences", adminHandler.AdminSelfNotifications)
			ar.Post("/{admin_username}/notifications/preferences", adminHandler.AdminSelfNotifications)

			// Server settings
			ar.Get("/settings", adminHandler.ConfigSettings)
			ar.Post("/settings", adminHandler.ConfigSettingsSave)
			ar.Get("/url", adminHandler.AdminURLSettings)
			ar.Post("/url", adminHandler.AdminURLSettingsSave)
			ar.Get("/notifications", adminHandler.ConfigNotifications)
			ar.Post("/notifications", adminHandler.ConfigNotifications)
			ar.Get("/database", adminHandler.AdminDatabasePage)
			ar.Post("/database", adminHandler.AdminDatabaseSave)
			ar.Post("/database/test", adminHandler.AdminDatabaseTest)

			// Branding
			ar.Get("/branding", adminHandler.ConfigBranding)
			ar.Post("/branding", adminHandler.ConfigBrandingSave)
			ar.Get("/web", adminHandler.ConfigWeb)
			ar.Post("/web", adminHandler.ConfigWebAction)
			ar.Get("/web/robots", adminHandler.ConfigWebRobots)
			ar.Post("/web/robots", adminHandler.ConfigWebRobotsSave)
			ar.Get("/web/security", adminHandler.ConfigWebSecurity)
			ar.Post("/web/security", adminHandler.ConfigWebSecuritySave)
			ar.Get("/web/well-known", adminHandler.ConfigWebWellKnown)
			ar.Get("/privacy", adminHandler.AdminPrivacy)
			ar.Post("/privacy", adminHandler.AdminPrivacySave)
			ar.Get("/compliance", adminHandler.ConfigCompliance)
			ar.Post("/compliance/report", adminHandler.AdminComplianceReportCreate)
			ar.Get("/compliance/report/{report_id}", adminHandler.AdminComplianceReportDownload)
			ar.Get("/compliance/breaches", adminHandler.AdminComplianceBreaches)
			ar.Get("/compliance/breaches/{breach_id}", adminHandler.AdminComplianceBreach)
			ar.Get("/compliance/breaches/{breach_id}/investigate", adminHandler.AdminComplianceBreachInvestigate)
			ar.Get("/compliance/breaches/{breach_id}/report", adminHandler.AdminComplianceBreachReport)
			ar.Post("/compliance/breaches", adminHandler.AdminComplianceBreachCreate)
			ar.Post("/compliance/breaches/{breach_id}", adminHandler.AdminComplianceBreachUpdate)
			ar.Post("/compliance/breaches/{breach_id}/{action:investigate|contain|notify|resolve}", adminHandler.AdminComplianceBreachAction)
			ar.Post("/compliance/standards", adminHandler.ConfigComplianceStandardSave)
			ar.Get("/tracking", adminHandler.AdminTracking)
			ar.Post("/tracking", adminHandler.AdminTrackingSave)
			ar.Post("/tracking/test", adminHandler.AdminTrackingTest)
			ar.Get("/contact", adminHandler.AdminContactSettings)
			ar.Post("/contact", adminHandler.AdminContactSettings)
			ar.Post("/contact/test", adminHandler.AdminContactSettingsTest)

			// Public page content
			ar.Get("/pages", adminHandler.AdminOperatorPages)
			ar.Get("/pages/contact", adminHandler.AdminContactPage)
			ar.Post("/pages/contact", adminHandler.AdminContactPageSave)
			ar.Get("/pages/{page:about|privacy|terms}", adminHandler.AdminOperatorPage)
			ar.Post("/pages/{page:about|privacy|terms}", adminHandler.AdminOperatorPageSave)
			ar.Get("/footer", adminHandler.AdminOperatorPage)
			ar.Post("/footer", adminHandler.AdminOperatorPageSave)
			ar.Post("/pages/{page:about|privacy|terms|help}/delete", adminHandler.AdminOperatorPageDelete)
			ar.Post("/pages/{page:about|privacy|terms|help}/preview", adminHandler.AdminOperatorPagePreview)
			ar.Get("/pages/help", adminHandler.AdminPagesHelp)
			ar.Post("/pages/help", adminHandler.AdminPagesHelpSave)
			ar.Get("/email/templates", adminHandler.AdminEmailTemplates)
			ar.Get("/email/templates/{name}", adminHandler.AdminEmailTemplates)
			ar.Post("/email/templates/{name}", adminHandler.AdminEmailTemplates)
			ar.Post("/email/templates/{name}/preview", adminHandler.AdminEmailTemplates)
			ar.Post("/email/templates/{name}/test", adminHandler.AdminEmailTemplateTest)
			ar.Post("/email/templates/{name}/reset", adminHandler.AdminEmailTemplates)

			// SSL/TLS
			ar.Get("/ssl", adminHandler.ConfigSSL)
			ar.Post("/ssl", adminHandler.ConfigSSLSave)
			ar.Post("/ssl/dns-credentials", adminHandler.ConfigSSLDNSCredentialsSave)
			ar.Post("/ssl/renew", adminHandler.ConfigSSLRenew)
			ar.Get("/network", adminHandler.AdminNetworkOverview)
			ar.Post("/network", adminHandler.AdminNetworkSave)
			ar.Get("/security", adminHandler.AdminSecurityOverview)
			ar.Get("/security/settings", adminHandler.AdminSecuritySettingsPage)
			ar.Post("/security/settings", adminHandler.AdminSecuritySettingsPage)

			// Scheduler
			ar.Get("/scheduler", adminHandler.ConfigScheduler)
			ar.Post("/scheduler/{id}", adminHandler.ConfigSchedulerAction)
			ar.Post("/scheduler/{id}/run", adminHandler.ConfigSchedulerAction)
			ar.Post("/scheduler/{id}/enable", adminHandler.ConfigSchedulerAction)
			ar.Post("/scheduler/{id}/disable", adminHandler.ConfigSchedulerAction)

			// Email
			ar.Get("/email", adminHandler.ConfigEmail)
			ar.Post("/email", adminHandler.ConfigEmailSave)
			ar.Post("/email/test", adminHandler.ConfigEmailTest)

			// Logs
			ar.Get("/logs", adminHandler.AdminLogFiles)
			ar.Get("/logs/settings", adminHandler.AdminLogFiles)
			ar.Get("/logs/audit", adminHandler.AdminLogAudit)
			ar.Get("/logs/security/fail2ban", adminHandler.AdminLogFail2banPage)
			ar.Get("/logs/security/fail2ban/download", adminHandler.AdminLogFail2banDownload)
			ar.Get("/logs/{type}/export", adminHandler.AdminLogExport)
			ar.Get("/logs/{type}/download", adminHandler.APIAdminLogDownload)
			ar.Get("/logs/{type}", adminHandler.AdminLogEntries)
			ar.Post("/logs/settings", adminHandler.AdminLogSettingsSave)
			ar.Post("/logs/test-format", adminHandler.AdminLogFormatTestPage)
			ar.Post("/logs/{type}/clear", adminHandler.AdminLogTruncate)

			// Backup/restore
			ar.Get("/backup", adminHandler.ConfigBackupManagement)
			ar.Post("/backup", adminHandler.ConfigBackupPost)
			ar.Post("/backup/password", adminHandler.ConfigBackupPassword)
			ar.Post("/backup/password/remove", adminHandler.ConfigBackupPasswordRemove)
			ar.Post("/backup/test", adminHandler.ConfigBackupTest)
			ar.Post("/backup/{id}/delete", adminHandler.ConfigBackupDelete)
			ar.Post("/backup/restore", func(w http.ResponseWriter, r *http.Request) {
				ctx := handler.WithBackupRestoreCallback(r.Context(), s.queueBackupRestore)
				adminHandler.ConfigBackupRestore(w, r.WithContext(ctx))
			})

			// Maintenance
			ar.Get("/maintenance", adminHandler.ConfigMaintenance)

			// Updates
			ar.Get("/updates", adminHandler.ConfigUpdates)
			ar.Post("/updates", adminHandler.ConfigUpdatesAction)
			ar.Post("/updates/check", adminHandler.ConfigUpdatesAction)
			ar.Post("/updates/apply", adminHandler.ConfigUpdatesAction)
			ar.Post("/updates/dismiss", adminHandler.ConfigUpdatesAction)

			// Server info
			ar.Get("/info", adminHandler.ConfigInfo)
			ar.Post("/restart", adminHandler.AdminRestartPageAction)

			// Metrics settings
			ar.Get("/metrics", adminHandler.ConfigMetrics)
			ar.Post("/metrics", adminHandler.ConfigMetricsSave)

			// Security — auth
			ar.Get("/security/auth", adminHandler.AdminAuthSettingsPage)
			ar.Post("/security/auth", adminHandler.AdminAuthSettingsPage)

			for _, providerType := range []string{"oidc", "ldap", "saml"} {
				ar.Get("/security/auth/"+providerType, adminHandler.ConfigAuthProvidersForType(providerType, ""))
				ar.Get("/security/auth/"+providerType+"/new", adminHandler.ConfigAuthProvidersForType(providerType, ""))
				ar.Get("/security/auth/"+providerType+"/{provider}", adminHandler.ConfigAuthProvidersForType(providerType, "{provider}"))
			}
			for _, providerType := range []string{"oidc", "ldap", "saml"} {
				ar.Post("/security/auth/"+providerType+"/new", adminHandler.ConfigAuthProviderAction(providerType, "save"))
				ar.Post("/security/auth/"+providerType+"/{provider}", adminHandler.ConfigAuthProviderAction(providerType, "save"))
				ar.Post("/security/auth/"+providerType+"/{provider}/enabled", adminHandler.ConfigAuthProviderAction(providerType, "enabled"))
				ar.Post("/security/auth/"+providerType+"/{provider}/test", adminHandler.ConfigAuthProviderAction(providerType, "test"))
				ar.Post("/security/auth/"+providerType+"/{provider}/remove", adminHandler.ConfigAuthProviderAction(providerType, "delete"))
			}
			ar.Get("/security/auth/saml/{provider}/metadata", adminHandler.AdminSAMLMetadata)
			ar.Post("/security/auth/saml/{provider}/certificate", adminHandler.SAMLCertificateAction)

			// Security — API tokens
			ar.Get("/security/tokens", adminHandler.ConfigSecurityTokens)
			ar.Post("/security/tokens/{id}/revoke", adminHandler.ConfigSecurityTokensAction)
			ar.Post("/security/tokens/{id}/rotate", adminHandler.ConfigSecurityTokensAction)

			// Security — rate limiting
			ar.Get("/security/ratelimit", adminHandler.ConfigSecurityRateLimit)
			ar.Post("/security/ratelimit", adminHandler.ConfigSecurityRateLimitSave)

			// Security — firewall
			ar.Get("/security/firewall", adminHandler.ConfigSecurityFirewall)
			ar.Get("/security/blocked-ips", adminHandler.ConfigBlockedIPs)
			ar.Post("/security/blocked-ips", adminHandler.BlockIPAction)
			ar.Get("/security/blocked-ips/export", adminHandler.IPBlockExport)
			ar.Get("/security/blocked-ips/{ip}", adminHandler.IPBlockDetailPage)
			ar.Post("/security/blocked-ips/{ip}/delete", adminHandler.IPBlockRemove)
			ar.Post("/security/blocked-ips/{ip}/extend", adminHandler.IPBlockExtendPage)
			ar.Post("/security/blocked-ips/{ip}/permanent", adminHandler.IPBlockPermanentPage)
			ar.Post("/security/blocked-ips/bulk", adminHandler.IPBlockBulkPage)

			// Security — allowlist
			ar.Get("/security/allowlist", adminHandler.ConfigSecurityAllowlist)
			ar.Post("/security/allowlist", adminHandler.ConfigSecurityAllowlistSave)
			ar.Post("/security/allowlist/check", adminHandler.ConfigSecurityAllowlistCheck)
			ar.Post("/security/allowlist/{id}/delete", adminHandler.ConfigSecurityAllowlistDeletePageAction)
			ar.Get("/security/locked-accounts", adminHandler.ConfigLockedAccounts)
			ar.Post("/security/locked-accounts/{kind}/{id}/unlock", adminHandler.UnlockLockedAccount)

			// Coordinated disclosure reports per PART 11.
			ar.Get("/security/encryption", adminHandler.AdminSecurityEncryption)
			ar.Post("/security/secrets/{name}/rotate", adminHandler.AdminSecuritySecretRotate)
			ar.Post("/security/token/regenerate", adminHandler.AdminSecurityTokenRegenerate)
			ar.Get("/security/keypair", adminHandler.AdminSecurityKeypair)
			for _, action := range []string{"generate", "publish", "rotate", "export", "import", "delete"} {
				ar.Post("/security/keypair/"+action, adminHandler.AdminSecurityKeypairAction)
			}
			ar.Get("/security/thanks", adminHandler.AdminSecurityThanks)
			ar.Post("/security/thanks", adminHandler.AdminSecurityThanksSave)
			ar.Get("/security/reports", adminHandler.AdminSecurityReports)
			ar.Get("/security/reports/{tracking_id}", adminHandler.AdminSecurityReport)
			ar.Post("/security/reports/{tracking_id}", adminHandler.AdminSecurityReportUpdate)
			ar.Get("/security/policy", adminHandler.AdminSecurityPolicy)
			ar.Post("/security/policy", adminHandler.AdminSecurityPolicySave)
			ar.Post("/security/policy/reset", adminHandler.AdminSecurityPolicyReset)

			// Network — Tor
			ar.Get("/network/tor", adminHandler.ConfigTorPage)
			ar.Post("/network/tor", adminHandler.TorSettingsSave)
			ar.Post("/network/tor/validate", adminHandler.TorSettingsValidatePageAction)
			ar.Post("/network/tor/restart", adminHandler.TorRestartPageAction)
			ar.Post("/network/tor/regenerate", adminHandler.TorRegeneratePageAction)
			ar.Post("/network/tor/vanity", adminHandler.TorVanityStartPageAction)
			ar.Post("/network/tor/vanity/cancel", adminHandler.TorVanityCancelPageAction)
			ar.Post("/network/tor/vanity/apply", adminHandler.TorVanityApplyPageAction)
			ar.Post("/network/tor/import", adminHandler.TorImportPageAction)
			ar.Get("/network/i2p", adminHandler.ConfigNetworkI2P)
			ar.Post("/network/i2p", adminHandler.ConfigNetworkI2PSave)
			ar.Post("/network/i2p/validate", adminHandler.ConfigNetworkI2PValidatePage)
			ar.Post("/network/i2p/restart", adminHandler.ConfigNetworkI2PRestartPage)
			ar.Post("/network/i2p/regenerate", adminHandler.ConfigNetworkI2PRegeneratePage)

			// Network — GeoIP
			ar.Get("/network/geoip", adminHandler.ConfigNetworkGeoIP)
			ar.Post("/network/geoip", adminHandler.ConfigNetworkGeoIPSave)
			ar.Post("/network/geoip/update", adminHandler.ConfigNetworkGeoIPUpdate)

			// Network — blocklists
			ar.Get("/network/blocklists", adminHandler.ConfigNetworkBlocklists)
			ar.Post("/network/blocklists", adminHandler.ConfigNetworkBlocklistsSave)
			ar.Post("/network/blocklists/update", adminHandler.ConfigNetworkBlocklistsUpdateAll)
			ar.Post("/network/blocklists/update/{id}", adminHandler.ConfigNetworkBlocklistUpdateSource)
			ar.Post("/network/blocklists/sources", adminHandler.ConfigNetworkBlocklistSourceAdd)
			ar.Post("/network/blocklists/sources/{id}", adminHandler.ConfigNetworkBlocklistSourceUpdate)
			ar.Post("/network/blocklists/sources/{id}/remove", adminHandler.ConfigNetworkBlocklistSourceRemove)

			// Custom domain management (PART 36) — server-rendered admin pages.
			ar.Get("/domains", adminHandler.ConfigDomains)
			ar.Get("/domains/{domain}", adminHandler.ConfigDomainDetail)
			ar.Post("/domains/{domain}/suspend", adminHandler.ConfigDomainSuspend)
			ar.Post("/domains/{domain}/unsuspend", adminHandler.ConfigDomainUnsuspend)
			ar.Post("/domains/{domain}/delete", adminHandler.ConfigDomainDelete)

			// User moderation
			ar.Get("/users", adminHandler.UserList)
			ar.Post("/users", adminHandler.CreateUser)

			// User invites
			ar.Get("/users/invites", adminHandler.ConfigUsersInvites)
			ar.Post("/users/invites", adminHandler.ConfigUsersInvitesAction)
			ar.Post("/users/invites/{id}/revoke", adminHandler.ConfigUsersInvitesRevoke)

			// Moderation queue
			ar.Get("/moderation/users", adminHandler.ConfigModerationUsers)
			ar.Get("/moderation/users/{id}", adminHandler.ConfigModerationUserDetail)
			ar.Post("/moderation/users/{id}/disable", adminHandler.ConfigModerationUserDisable)
			ar.Post("/moderation/users/{id}/enable", adminHandler.ConfigModerationUserEnable)
			ar.Post("/moderation/users/{id}/delete", adminHandler.ConfigModerationUserDelete)

			// Organization audit pages
			ar.Get("/orgs/{slug}/security/audit", adminHandler.AdminOrgAudit)

			if s.config.Server.Orgs.Enabled {
				ar.Get("/moderation/orgs", adminHandler.ConfigModerationOrgs)
				ar.Get("/moderation/orgs/{slug}", adminHandler.ConfigModerationOrgDetail)
				ar.Post("/moderation/orgs/{slug}/disable", adminHandler.ConfigModerationOrgDisable)
				ar.Post("/moderation/orgs/{slug}/enable", adminHandler.ConfigModerationOrgEnable)
				ar.Post("/moderation/orgs/{slug}/delete", adminHandler.ConfigModerationOrgDelete)
				if s.config.Server.Orgs.NormalizedCreationMode() != "disabled" {
					ar.Get("/moderation/orgs/new", adminHandler.ConfigModerationOrgNew)
					ar.Post("/moderation/orgs", adminHandler.ConfigModerationOrgCreate)
				}
				if s.config.Server.Orgs.NormalizedCreationMode() == "invite" {
					ar.Get("/moderation/orgs/invites", adminHandler.ConfigModerationOrgInvites)
					ar.Post("/moderation/orgs/invites", adminHandler.ConfigModerationOrgInviteCreate)
					ar.Post("/moderation/orgs/invites/{invite_id}/revoke", adminHandler.ConfigModerationOrgInviteRevoke)
				}
			}
			// Cluster
			ar.Get("/nodes", adminHandler.ConfigClusterNodes)
			ar.Get("/nodes/remove", adminHandler.ConfigClusterRemoveSelf)
			ar.Post("/nodes/remove", adminHandler.ConfigClusterRemoveSelf)
			ar.Get("/nodes/add", adminHandler.ConfigClusterAdd)
			ar.Post("/nodes/add", adminHandler.ConfigClusterAddAction)
			ar.Post("/nodes/add/join", adminHandler.ConfigClusterJoinPageAction)
			ar.Get("/nodes/settings", adminHandler.ConfigClusterSettings)
			ar.Post("/nodes/settings", adminHandler.ConfigClusterSettingsAction)
			ar.Post("/nodes/api-key", adminHandler.ConfigClusterAPIKeySet)
			ar.Post("/nodes/api-key/remove", adminHandler.ConfigClusterAPIKeyRemove)
			ar.Get("/nodes/{node}", adminHandler.ConfigClusterNode)

		})
	})

	// Bearer token middleware factory for API routes
	baseBearerMiddleware := BearerAuthMiddlewareWithOperatorSource(tokenService, s.operatorHashSnapshot, service.NewClusterService(s.store))
	bearerMiddleware := func(next http.Handler) http.Handler {
		return baseBearerMiddleware(PrimaryAdminRecoveryMiddleware(s.configDir, tokenService, recoveryClusterService)(next))
	}

	// /api/autodiscover — NOT versioned; clients call this before knowing the API version (AI.md PART 14).
	autodiscover := handler.AutodiscoverHandlerWithCLIVersions(s.Version, s.config, func() *apktor.TorManager { return s.torManager }, func() *i2psvc.Manager { return s.i2pManager }, func() map[string]handler.AutodiscoverRelease {
		versions := make(map[string]handler.AutodiscoverRelease)
		if s.cliBinaryHandler == nil {
			return versions
		}
		for platform, release := range s.cliBinaryHandler.Versions() {
			versions[platform] = handler.AutodiscoverRelease{Version: release.Version, SHA256: release.SHA256}
		}
		return versions
	})
	s.router.Get("/api/autodiscover", autodiscover)
	s.router.Get(s.config.Server.APIBasePath(), autodiscover)

	// /api/healthz — unversioned direct alias (AI.md PART 14). Serves the same
	// JSON handler as /api/v1/server/healthz, mounted directly (no redirect).
	s.router.Get("/api/healthz", healthAPI)

	// Versioned API — mount prefix comes from config (PART 13/14), never hardcoded.
	browserReports := handler.NewBrowserReportHandler(s.log)
	browserReports.SetPolicy(s.config.Web.CSP.ReportsSampleRate, s.config.Web.Reports.RateLimitPerMinute, s.config.Server.Privacy.HashReportIPs, []byte(s.config.Server.Security.RuntimeEncryptionKey()))
	s.router.Route(s.config.Server.APIBasePath(), func(r chi.Router) {
		r.Use(SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders))
		if s.config.Server.Metrics.Enabled {
			mountMetricsRoutes(r, "/server/metrics", s.metricsHandler)
		}
		cliDownload := http.Handler(s.cliBinaryHandler)
		if s.config.Client.BinaryDownload.RequireAuth {
			cliDownload = bearerMiddleware(MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods })(cliDownload))
		}
		r.With(RateLimitMiddleware(rateLimiter)).Method(http.MethodGet, "/cli/binaries/{filename}", cliDownload)
		clusterJoin := handler.NewClusterJoinHandler(s.clusterService, s.config, s.configDir, s.Version)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/server/"+adminPath+"/nodes/join", clusterJoin.ServeHTTP)

		// Public endpoints (no auth)
		r.Get("/server/healthz", healthAPI)
		r.Get("/server/healthz.txt", healthAPI)
		r.Get("/server/cluster/identity", adminHandler.APIClusterIdentity)
		if s.config.Server.Features.Federation.Enabled {
			r.Get("/federation/announcements", federationHandler.Feed)
		}
		r.Get("/server/"+adminPath+"/setup", setupAPI.Status)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/server/"+adminPath+"/setup/verify", setupAPI.Verify)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/server/"+adminPath+"/setup/recovery", setupAPI.Recover)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/server/"+adminPath+"/setup/account", setupAPI.Account)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/server/"+adminPath+"/setup/token", setupAPI.Token)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/server/"+adminPath+"/setup/config", setupAPI.SaveConfig)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/server/"+adminPath+"/setup/security", setupAPI.Security)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/server/"+adminPath+"/setup/totp/setup", setupAPI.TOTPSetup)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/server/"+adminPath+"/setup/totp/verify", setupAPI.TOTPVerify)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/server/"+adminPath+"/setup/totp/recovery-keys/ack", setupAPI.TOTPRecoveryKeysAck)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/server/"+adminPath+"/setup/services", setupAPI.Services)
		r.With(RateLimitMiddleware(rateLimiter)).Post("/server/"+adminPath+"/setup/complete", setupAPI.Complete)
		// OpenAPI JSON spec — canonical per spec PART 14 + IDEA.md
		r.Get("/server/swagger", appswagger.SpecHandlerWithRoutes(s.Version, s.config.Server.APIBasePath(), s.config.Server.AdminPath, s.router, s.config))
		// GraphQL — canonical versioned route per spec PART 14; same handler
		// as the unversioned /api/graphql alias above.
		r.Get("/server/graphql", graphql.QueryHandler(graphqlResolver))
		r.Post("/server/graphql", graphql.QueryHandler(graphqlResolver))

		// Browser reports are anonymous, append-only sinks with shared limits
		// and sanitization across all report types (AI.md PART 11/34).
		r.Post("/server/reports/{name}", browserReports.ServeHTTP)

		// Public server information API endpoints per PART 16.
		r.Get("/server/about", pagesHandler.APIAbout)
		r.Get("/server/help", pagesHandler.APIHelp)
		r.Get("/server/help/mcp", mcpHelpHandler.API)
		r.Get("/server/privacy", pagesHandler.APIPrivacy)
		r.Get("/server/terms", pagesHandler.APITerms)
		r.Get("/server/preferences", pagesHandler.APIPreferences)
		r.Post("/server/preferences", pagesHandler.APIPreferencesSave)
		r.Get("/server/preferences/sync", pagesHandler.APIPreferencesSync)
		r.Get("/server/preferences/sync/import", pagesHandler.APIPreferencesImport)
		r.Get("/server/dpo", pagesHandler.APIDPO)
		r.Get("/server/security", pagesHandler.APISecurity)
		r.Get("/server/security/policy", pagesHandler.APISecurityPolicy)
		r.Get("/server/security/thanks", pagesHandler.APISecurityThanks)
		r.Get("/server/contact", pagesHandler.APIContactForm)
		r.Post("/server/contact", pagesHandler.APIContact)

		// Auth API — /api/v1/server/auth/*
		r.Route("/server/auth", func(ar chi.Router) {
			ar.Use(RateLimitMiddleware(rateLimiter))
			ar.Post("/login", authUserHandler.Login)
			ar.Get("/saml/{provider}/metadata", adminHandler.APIPublicSAMLMetadata)
			if oidcHandler == nil {
				unavailable := externalAuthUnavailableHandler
				ar.Get("/saml", unavailable)
				ar.Get("/saml/{provider}", unavailable)
				ar.Post("/saml/{provider}/exchange", unavailable)
				ar.With(bearerMiddleware).Post("/saml/{provider}/slo", unavailable)
				ar.Get("/oidc/{provider}", unavailable)
				ar.Post("/oidc/{provider}/callback", unavailable)
				ar.Get("/ldap", unavailable)
				ar.Post("/ldap/{provider}", unavailable)
				ar.Post("/ldap/{provider}/exchange", unavailable)
			} else {
				ar.Get("/saml", oidcHandler.APISAMLProviders)
				ar.Get("/saml/{provider}", oidcHandler.SAMLBegin)
				ar.Post("/saml/{provider}/exchange", oidcHandler.SAMLExchange)
				ar.With(bearerMiddleware).Post("/saml/{provider}/slo", oidcHandler.SAMLAPILogout)
				ar.Get("/oidc/{provider}", oidcHandler.Begin)
				ar.Post("/oidc/{provider}/callback", oidcHandler.Callback)
				ar.Get("/ldap", oidcHandler.APILDAPProviders)
				ar.Post("/ldap/{provider}", oidcHandler.APILDAPLogin)
				ar.Post("/ldap/{provider}/exchange", oidcHandler.APILDAPExchange)
			}
			ar.With(bearerMiddleware).Post("/password/change-required", authUserHandler.ChangeRequiredPassword)
			ar.Post("/refresh", authUserHandler.APIRefreshSession)
			ar.With(bearerMiddleware).Post("/logout", authUserHandler.APILogout)
			ar.Post("/2fa", twoFactorHandler.Verify)
			ar.Post("/recovery/use", twoFactorHandler.Recovery)
			ar.Post("/passkey/challenge", twoFactorHandler.PasskeyChallenge)
			ar.Post("/passkey/verify", twoFactorHandler.PasskeyVerify)
			ar.Post("/register", authUserHandler.Register)
			ar.Post("/verify", authUserHandler.APIVerifyUserEmail)
			ar.Get("/activate/{token}", authUserHandler.APIValidateUserActivation)
			ar.Post("/activate/{token}", authUserHandler.APIActivateUser)
			ar.Get("/invite/user/{token}", authUserHandler.APIValidateUserInvite)
			ar.Post("/invite/user/{token}", authUserHandler.APICompleteUserInvite)
			ar.Get("/invite/server/{token}", authUserHandler.APIValidateAdminInvite)
			ar.Post("/invite/server/{token}", authUserHandler.APICompleteAdminInvite)
			ar.Post("/password/forgot", passwordHandler.ForgotPassword)
			ar.Post("/username/forgot", passwordHandler.ForgotUsername)
			ar.Post("/password/reset", passwordHandler.ResetPassword)
			ar.With(bearerMiddleware, MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods })).Get("/check", pagesHandler.APIAuthCheck)
		})

		// Admin API — /api/v1/server/{adminPath}/*
		r.Route("/server/"+adminPath, func(ar chi.Router) {
			ar.Use(bearerMiddleware)
			// Admin API endpoints accept ONLY admin-scoped (adm_) tokens; a
			// usr_/org_ token must never reach server management (PART 24).
			ar.Use(RequireBearerAdmin)
			ar.Use(RequireAdminTokenScope)
			ar.Use(MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods }))
			ar.Get("/status", s.APIAdminStatus)
			ar.Get("/stats", s.APIAdminStats)
			ar.Get("/nodes", adminHandler.APIClusterNodes)
			ar.Post("/nodes/tokens", adminHandler.APIClusterJoinToken)
			ar.Put("/nodes/api-key", adminHandler.APIClusterAPIKey)
			ar.Delete("/nodes/api-key", adminHandler.APIClusterAPIKey)
			ar.Get("/nodes/settings", adminHandler.APIClusterSettings)
			ar.Patch("/nodes/settings", adminHandler.APIClusterSettings)
			ar.Get("/nodes/{node}", adminHandler.APIClusterNode)
			ar.Post("/nodes/leave", adminHandler.APIClusterLeave)
			ar.Patch("/federation", federationHandler.AdminEnableAPI)
			ar.Post("/federation/peers/key", federationHandler.RotatePeerKeyAPI)
			ar.Get("/federation/peers", federationHandler.AdminPeersAPI)
			ar.Delete("/federation/imported", federationHandler.PurgeReceivedAPI)
			ar.Post("/federation/peers", federationHandler.AdminPeersAPI)
			ar.Patch("/federation/peers", federationHandler.AdminPeersAPI)
			ar.Delete("/federation/peers", federationHandler.AdminPeersAPI)
			ar.Get("/{admin_username}/profile", adminHandler.AdminSelfProfile)
			ar.Patch("/{admin_username}/profile", adminHandler.AdminSelfProfile)
			ar.Post("/{admin_username}/profile/password", adminHandler.AdminSelfPassword)
			ar.Get("/{admin_username}/profile/email", adminHandler.AdminSelfEmail)
			ar.Patch("/{admin_username}/profile/email", adminHandler.AdminSelfEmail)
			ar.Get("/{admin_username}/profile/token", adminHandler.AdminSelfToken)
			ar.Post("/{admin_username}/profile/token", adminHandler.AdminSelfToken)
			ar.Get("/{admin_username}/profile/security", adminHandler.AdminSelfSecurity)
			ar.Patch("/{admin_username}/profile/security", adminHandler.AdminSelfSecurity)
			ar.Post("/{admin_username}/profile/security/totp/setup", adminHandler.AdminTOTPSetup)
			ar.Post("/{admin_username}/profile/security/totp/verify", adminHandler.AdminTOTPVerify)
			ar.Post("/{admin_username}/profile/security/totp/disable", adminHandler.AdminTOTPDisable)
			ar.Post("/{admin_username}/profile/security/totp/recovery-keys", adminHandler.AdminSelfRecoveryKeys)
			ar.Post("/{admin_username}/profile/security/reauthenticate/passkey/challenge", adminHandler.AdminSelfReauthenticationPasskeyChallenge)
			ar.Post("/{admin_username}/profile/security/passkey/setup", adminHandler.AdminPasskeySetup)
			ar.Post("/{admin_username}/profile/security/passkey/register", adminHandler.AdminPasskeyRegister)
			ar.Post("/{admin_username}/profile/security/recovery-keys/ack", adminHandler.AdminAcknowledgeRecoveryKeys)
			ar.Get("/{admin_username}/profile/security/sessions", adminHandler.AdminSelfSessions)
			ar.Delete("/{admin_username}/profile/security/sessions/{id}", adminHandler.AdminSelfRevokeSession)
			ar.Delete("/{admin_username}/profile/security/passkey/{passkey_id}", adminHandler.AdminPasskeyRemove)
			ar.Patch("/{admin_username}/profile/security/passkey/{passkey_id}", adminHandler.AdminPasskeyRename)
			ar.Get("/{admin_username}/preferences", adminHandler.AdminSelfPreferences)
			ar.Patch("/{admin_username}/preferences", adminHandler.AdminSelfPreferences)
			ar.Get("/{admin_username}/notifications", adminHandler.AdminSelfNotificationHistory)
			ar.Get("/{admin_username}/notifications/ws", adminHandler.APIAdminNotificationWebSocket)
			ar.Delete("/{admin_username}/notifications", adminHandler.AdminSelfNotificationHistory)
			ar.Post("/{admin_username}/notifications/{notification_id}/read", adminHandler.AdminSelfNotificationHistory)
			ar.Post("/{admin_username}/notifications/read-all", adminHandler.AdminSelfNotificationHistory)
			ar.Get("/{admin_username}/notifications/preferences", adminHandler.AdminSelfNotifications)
			ar.Patch("/{admin_username}/notifications/preferences", adminHandler.AdminSelfNotifications)
			ar.Get("/security/settings", adminHandler.AdminSecuritySettingsAPI)
			ar.Patch("/security/settings", adminHandler.AdminSecuritySettingsAPI)
			ar.Get("/security/ratelimit", adminHandler.APIServerRateLimits)
			ar.Patch("/security/ratelimit", adminHandler.APIServerRateLimits)
			ar.Get("/roles", adminHandler.APIServerRoles)
			ar.Post("/roles", adminHandler.APIServerRoles)
			ar.Get("/roles/{id}", adminHandler.APIServerRole)
			ar.Patch("/roles/{id}", adminHandler.APIServerRole)
			ar.Delete("/roles/{id}", adminHandler.APIServerRole)
			ar.Get("/security/tokens", adminHandler.APIAdminTokens)
			ar.Delete("/security/tokens/{id}", adminHandler.APIRevokeAdminToken)
			ar.Post("/security/tokens/{id}/rotate", adminHandler.APIRotateAdminToken)
			ar.Get("/security/auth", adminHandler.AdminAuthSettingsAPI)
			ar.Patch("/security/auth", adminHandler.AdminAuthSettingsAPI)
			ar.Get("/security/allowlist", adminHandler.APIAllowlist)
			ar.Post("/security/allowlist", adminHandler.APIAllowlist)
			ar.Delete("/security/allowlist/{id}", adminHandler.APIAllowlist)
			ar.Get("/security/allowlist/check/{ip}", adminHandler.APIAllowlist)
			ar.Get("/network/blocklists", adminHandler.APIBlocklists)
			ar.Patch("/network/blocklists", adminHandler.APIBlocklists)
			ar.Post("/network/blocklists/sources", adminHandler.APIBlocklistSource)
			ar.Patch("/network/blocklists/sources/{id}", adminHandler.APIBlocklistSource)
			ar.Delete("/network/blocklists/sources/{id}", adminHandler.APIBlocklistSource)
			ar.Post("/network/blocklists/update", adminHandler.APIBlocklistUpdate)
			ar.Post("/network/blocklists/update/{id}", adminHandler.APIBlocklistUpdate)
			ar.Get("/network/blocklists/stats", adminHandler.APIBlocklistStats)
			ar.Get("/network/blocklists/check/{ip}", adminHandler.APIBlocklistCheck)
			ar.Get("/compliance/standards", adminHandler.APIComplianceStandards)
			ar.Patch("/compliance/standards", adminHandler.APIComplianceStandards)
			ar.Get("/compliance", adminHandler.APIComplianceStatus)
			ar.Post("/compliance/report", adminHandler.APIComplianceReport)
			ar.Get("/compliance/report/{report_id}", adminHandler.APIComplianceReport)
			ar.Get("/compliance/breaches", adminHandler.APIComplianceBreaches)
			ar.Post("/compliance/breaches", adminHandler.APIComplianceBreaches)
			ar.Get("/compliance/breaches/{breach_id}", adminHandler.APIComplianceBreach)
			ar.Patch("/compliance/breaches/{breach_id}", adminHandler.APIComplianceBreach)
			ar.Post("/compliance/breaches/{breach_id}/investigate", adminHandler.APIComplianceBreachAction)
			ar.Post("/compliance/breaches/{breach_id}/contain", adminHandler.APIComplianceBreachAction)
			ar.Post("/compliance/breaches/{breach_id}/notify", adminHandler.APIComplianceBreachAction)
			ar.Post("/compliance/breaches/{breach_id}/resolve", adminHandler.APIComplianceBreachAction)
			ar.Get("/compliance/breaches/{breach_id}/affected", adminHandler.APIComplianceBreachAggregate)
			ar.Get("/compliance/breaches/{breach_id}/timeline", adminHandler.APIComplianceBreachTimeline)
			ar.Get("/compliance/breaches/{breach_id}/report", adminHandler.APIComplianceBreachReport)
			ar.Get("/compliance/audit", adminHandler.APIComplianceAudit)
			ar.Get("/admins/count", adminHandler.APIAdminCount)
			ar.Delete("/admins/{username}", adminHandler.APIDeleteAdmin)
			ar.Post("/admins/{username}/disable", adminHandler.APIDisableAdmin)
			ar.Post("/admins/{username}/enable", adminHandler.APIEnableAdmin)
			ar.Post("/admins/invite", adminHandler.APICreateAdminInvite)
			ar.Get("/admins/invites", adminHandler.APIAdminInvites)
			ar.Delete("/admins/invites/{id}", adminHandler.APIRevokeAdminInvite)
			ar.Post("/restart", adminHandler.APIAdminRestart)
			ar.Get("/users", adminHandler.APIUserList)
			ar.Post("/users", adminHandler.APICreateUser)
			ar.Get("/moderation/users", adminHandler.APIUserList)
			ar.Get("/moderation/users/{id}", adminHandler.APIUserDetail)
			ar.Post("/moderation/users/{id}/disable", adminHandler.APIDisableUser)
			ar.Post("/moderation/users/{id}/enable", adminHandler.APIEnableUser)
			ar.Delete("/moderation/users/{id}", adminHandler.APIDeleteModeratedUser)
			ar.Post("/moderation/users/{id}/sessions/revoke", adminHandler.APIRevokeModeratedUserSessions)
			ar.Put("/moderation/users/{id}/role", adminHandler.APIAssignModeratedUserRole)
			ar.Post("/moderation/users/{id}/password-reset", adminHandler.APISendModeratedUserPasswordReset)
			ar.Post("/moderation/users/{id}/2fa/disable", adminHandler.APIDisableModeratedUserTOTP)
			ar.Get("/users/invites", adminHandler.APIUserInvites)
			ar.Post("/users/invites", adminHandler.APICreateUserInvite)
			ar.Get("/users/invites/{id}", adminHandler.APIGetUserInvite)
			ar.Delete("/users/invites/{id}", adminHandler.APIRevokeUserInvite)
			if s.config.Server.Orgs.Enabled {
				ar.Get("/moderation/orgs", adminHandler.APIModerationOrgs)
				ar.Get("/moderation/orgs/{slug}", adminHandler.APIModerationOrgDetail)
				ar.Delete("/moderation/orgs/{slug}", adminHandler.APIModerationOrgDelete)
				ar.Post("/moderation/orgs/{slug}/disable", adminHandler.APIModerationOrgDisable)
				ar.Post("/moderation/orgs/{slug}/enable", adminHandler.APIModerationOrgEnable)
				if s.config.Server.Orgs.NormalizedCreationMode() != "disabled" {
					ar.Post("/moderation/orgs", adminHandler.APIModerationOrgCreate)
				}
				if s.config.Server.Orgs.NormalizedCreationMode() == "invite" {
					ar.Get("/moderation/orgs/invites", adminHandler.APIModerationOrgInvites)
					ar.Post("/moderation/orgs/invites", adminHandler.APIModerationOrgInvites)
					ar.Delete("/moderation/orgs/invites/{invite_id}", adminHandler.APIModerationOrgInviteRevoke)
				}
			}
			ar.Get("/security/locked-accounts", adminHandler.ConfigLockedAccounts)
			ar.Get("/security/reports", adminHandler.APISecurityReports)
			ar.Get("/security/reports/{tracking_id}", adminHandler.APISecurityReport)
			ar.Patch("/security/reports/{tracking_id}", adminHandler.APISecurityReport)
			ar.Get("/security/policy", adminHandler.APIServerSecurityPolicy)
			ar.Put("/security/policy", adminHandler.APIServerSecurityPolicy)
			ar.Delete("/security/policy", adminHandler.APIServerSecurityPolicy)
			ar.Delete("/security/locked-accounts/{kind}/{id}", adminHandler.UnlockLockedAccount)
			ar.Get("/security/blocked-ips", adminHandler.APIListBlockedIPs)
			ar.Post("/security/blocked-ips", adminHandler.APIBlockIPAction)
			ar.Get("/security/blocked-ips/export", adminHandler.APIIPBlockExport)
			ar.Post("/security/blocked-ips/bulk", adminHandler.APIIPBlockBulk)
			ar.Delete("/security/blocked-ips/expired", adminHandler.IPBlockPurgeExpired)
			ar.Get("/security/blocked-ips/{ip}", adminHandler.IPBlockDetail)
			ar.Delete("/security/blocked-ips/{ip}", adminHandler.APIIPBlockRemove)
			ar.Patch("/security/blocked-ips/{ip}", adminHandler.APIIPBlockUpdate)
			// Server settings API
			ar.Get("/settings", adminHandler.APIConfigSettings)
			ar.Patch("/settings", adminHandler.APIConfigSettingsSave)
			ar.Put("/settings/database", adminHandler.APIDatabaseSettings)
			ar.Post("/settings/database/test", adminHandler.APIDatabaseSettingsTest)
			ar.Get("/notifications", adminHandler.APIAdminNotifications)
			ar.Patch("/notifications", adminHandler.APIAdminNotifications)
			ar.Get("/privacy", adminHandler.APIAdminPrivacy)
			ar.Patch("/privacy", adminHandler.APIAdminPrivacy)
			ar.Get("/url/settings", adminHandler.APIAdminURLSettings)
			ar.Patch("/url/settings", adminHandler.APIAdminURLSettings)
			ar.Get("/ssl", adminHandler.APIAdminSSL)
			ar.Patch("/ssl", adminHandler.APIAdminSSL)
			ar.Get("/metrics", adminHandler.APIAdminMetrics)
			ar.Patch("/metrics", adminHandler.APIAdminMetrics)
			ar.Get("/ssl/dns-credentials", adminHandler.APIAdminSSLDNSCredentials)
			ar.Patch("/ssl/dns-credentials", adminHandler.APIAdminSSLDNSCredentials)
			ar.Post("/ssl/renew", adminHandler.APIAdminSSLRenew)
			ar.Get("/updates", adminHandler.APIAdminUpdates)
			ar.Patch("/updates", adminHandler.APIAdminUpdatesPatch)
			ar.Post("/updates/check", adminHandler.APIAdminUpdatesCheck)
			ar.Post("/updates/apply", adminHandler.APIAdminUpdatesApply)
			ar.Post("/updates/dismiss", adminHandler.APIAdminUpdatesDismiss)
			ar.Get("/billing/plans", adminHandler.AdminBillingPlans)
			ar.Post("/billing/plans", adminHandler.AdminBillingPlans)
			ar.Patch("/billing/plans/{plan_id}", adminHandler.AdminBillingPlan)
			ar.Delete("/billing/plans/{plan_id}", adminHandler.AdminBillingPlan)
			ar.Get("/billing/providers", adminHandler.AdminBillingProviders)
			ar.Get("/billing/invoices", adminHandler.AdminBillingInvoices)
			ar.Post("/billing/invoices", adminHandler.AdminBillingInvoices)
			ar.Post("/billing/invoices/{invoice_id}/payments", adminHandler.AdminBillingManualPayment)
			ar.Get("/billing/tax-rates", adminHandler.AdminBillingTaxRates)
			ar.Post("/billing/tax-rates", adminHandler.AdminBillingTaxRates)
			ar.Get("/billing/webhooks", adminHandler.AdminBillingWebhooks)
			ar.Get("/billing/accounts", adminHandler.AdminBillingAccounts)
			ar.Post("/billing/accounts/{account_id}/tax-id/verification", adminHandler.AdminBillingTaxIDVerification)
			ar.Post("/billing/tax-providers/{provider_id}/credentials", adminHandler.AdminBillingTaxProviderCredentials)
			ar.Get("/billing/credit-notes", adminHandler.AdminBillingCreditNotes)
			ar.Post("/billing/credit-notes", adminHandler.AdminBillingCreditNotes)
			ar.Get("/billing/reports", adminHandler.AdminBillingReports)
			ar.Get("/billing/payment-attempts/unknown", adminHandler.AdminBillingUnknownAttempts)
			ar.Post("/billing/payment-attempts/{attempt_id}/resolution", adminHandler.AdminBillingUnknownAttempts)
			ar.Patch("/billing/providers/{provider_id}", adminHandler.AdminBillingProvider)
			ar.Post("/billing/providers/{provider_id}/credentials", adminHandler.AdminBillingProviderCredentials)
			ar.Post("/billing/providers/{provider_id}/test", adminHandler.AdminBillingProviderTest)
			ar.Get("/billing/audit", adminHandler.AdminBillingAudit)
			// Branding API
			ar.Get("/tracking", adminHandler.APIAdminTracking)
			ar.Patch("/tracking", adminHandler.APIAdminTracking)
			// Branding API
			ar.Get("/branding", adminHandler.APIConfigBranding)
			ar.Patch("/branding", adminHandler.APIConfigBrandingSave)
			// Page content API
			ar.Get("/announcements", adminHandler.APIAdminAnnouncements)
			ar.Patch("/announcements", adminHandler.APIAdminAnnouncements)
			ar.Get("/pages", adminHandler.APIAdminOperatorPages)
			ar.Get("/footer", adminHandler.APIAdminFooter)
			ar.Patch("/footer", adminHandler.APIAdminFooter)
			ar.Get("/pages/contact", adminHandler.APIAdminContactPage)
			ar.Patch("/pages/contact", adminHandler.APIAdminContactPage)
			ar.Get("/contact", adminHandler.APIAdminContactSettings)
			ar.Patch("/contact", adminHandler.APIAdminContactSettings)
			ar.Post("/contact/test", adminHandler.APIAdminContactTest)
			ar.Get("/pages/help", adminHandler.APIAdminPagesHelp)
			ar.Patch("/pages/help", adminHandler.APIAdminPagesHelp)
			// Web configuration and exact well-known previews (PART 17).
			ar.Get("/web", adminHandler.APIAdminWeb)
			ar.Patch("/web", adminHandler.APIAdminWeb)
			ar.Get("/web/robots", adminHandler.APIAdminWebRobots)
			ar.Patch("/web/robots", adminHandler.APIAdminWebRobots)
			ar.Get("/web/robots/preview", adminHandler.APIAdminWebRobotsPreview)
			ar.Get("/web/security", adminHandler.APIAdminWebSecurity)
			ar.Patch("/web/security", adminHandler.APIAdminWebSecurity)
			ar.Get("/web/security/preview", adminHandler.APIAdminWebSecurityPreview)
			ar.Get("/web/well-known", adminHandler.APIAdminWellKnown)
			ar.Get("/web/well-known/preview/{name}", adminHandler.APIAdminWellKnownPreview)
			ar.Get("/email", adminHandler.APIAdminEmailSettings)
			ar.Patch("/email", adminHandler.APIAdminEmailSettings)
			ar.Post("/email/test", adminHandler.APIAdminEmailTest)
			ar.Get("/email/templates", adminHandler.APIAdminEmailTemplates)
			ar.Get("/email/templates/{name}", adminHandler.APIAdminEmailTemplates)
			ar.Put("/email/templates/{name}", adminHandler.APIAdminEmailTemplates)
			ar.Post("/email/templates/{name}/reset", adminHandler.APIAdminEmailTemplates)
			ar.Post("/email/templates/{name}/preview", adminHandler.APIAdminEmailTemplates)
			ar.Post("/email/templates/{name}/test", adminHandler.APIAdminEmailTemplateTestAPI)
			for _, page := range []string{"about", "privacy", "terms"} {
				ar.Get("/pages/"+page, adminHandler.APIAdminOperatorPage)
				ar.Patch("/pages/"+page, adminHandler.APIAdminOperatorPage)
			}
			ar.Delete("/pages/{page:about|privacy|terms|help}", adminHandler.APIAdminPageReset)
			ar.Post("/pages/{page:about|privacy|terms|help}/preview", adminHandler.APIAdminPagePreview)
			// Info API
			ar.Get("/info", adminHandler.APIConfigInfo)
			// Log API
			ar.Get("/logs", adminHandler.APIAdminLogFiles)
			ar.Get("/logs/settings", adminHandler.APIAdminLogSettings)
			ar.Patch("/logs/settings", adminHandler.APIAdminLogSettings)
			ar.Get("/logs/security/fail2ban", adminHandler.APIAdminLogFail2ban)
			ar.Get("/logs/{type}/export", adminHandler.APIAdminLogExport)
			ar.Post("/logs/test-format", adminHandler.APIAdminLogFormatTest)
			ar.Get("/logs/{type}/download", adminHandler.APIAdminLogDownload)
			ar.Get("/logs/{type}", adminHandler.APIAdminLogEntries)
			ar.Delete("/logs/{type}", adminHandler.APIAdminLogTruncate)
			// Backup API (PART 22)
			ar.Get("/backup", adminHandler.APIBackupList)
			ar.Post("/backup", adminHandler.APIBackupCreate)
			ar.Get("/backup/{id}", adminHandler.APIBackupDetail)
			ar.Delete("/backup/{id}", adminHandler.APIBackupDelete)
			ar.Get("/backup/{id}/download", adminHandler.APIBackupDownload)
			ar.Post("/backup/test", adminHandler.APIBackupTest)
			ar.Get("/backup/settings", adminHandler.APIBackupSettings)
			ar.Patch("/backup/settings", adminHandler.APIBackupSettingsPatch)
			ar.Post("/backup/restore", func(w http.ResponseWriter, r *http.Request) {
				ctx := handler.WithBackupRestoreCallback(r.Context(), s.queueBackupRestore)
				adminHandler.APIBackupRestore(w, r.WithContext(ctx))
			})
			// Scheduler API (PART 19)
			ar.Get("/scheduler", adminHandler.APIConfigScheduler)
			ar.Get("/scheduler/{id}", adminHandler.APIConfigSchedulerTask)
			ar.Patch("/scheduler/{id}", adminHandler.APIConfigSchedulerUpdate)
			ar.Post("/scheduler/{id}/run", adminHandler.APIConfigSchedulerRun)
			ar.Post("/scheduler/{id}/enable", adminHandler.APIConfigSchedulerEnable)
			ar.Post("/scheduler/{id}/disable", adminHandler.APIConfigSchedulerDisable)
			ar.Get("/scheduler/{id}/history", adminHandler.APIConfigSchedulerHistory)
			// Maintenance API
			ar.Get("/maintenance", adminHandler.APIConfigMaintenance)
			ar.Patch("/maintenance", adminHandler.APIConfigMaintenanceSave)
			// Network/Tor API
			ar.Get("/network", adminHandler.APIAdminNetwork)
			ar.Patch("/network", adminHandler.APIAdminNetworkUpdate)
			ar.Get("/network/geoip", adminHandler.APIAdminGeoIP)
			ar.Patch("/network/geoip", adminHandler.APIAdminGeoIP)
			ar.Post("/network/geoip/update", adminHandler.APIAdminGeoIPUpdate)
			ar.Get("/network/tor", adminHandler.APIConfigNetworkTorFull)
			ar.Patch("/network/tor", adminHandler.APIConfigNetworkTorSave)
			ar.Post("/network/tor/validate", adminHandler.APIConfigNetworkTorValidate)
			ar.Post("/network/tor/regenerate", adminHandler.APIConfigNetworkTorRegenerate)
			ar.Post("/network/tor/restart", adminHandler.APIConfigNetworkTorRestart)
			ar.Get("/network/tor/vanity", adminHandler.APIConfigNetworkTorVanity)
			ar.Post("/network/tor/vanity", adminHandler.APIConfigNetworkTorVanity)
			ar.Delete("/network/tor/vanity", adminHandler.APIConfigNetworkTorVanity)
			ar.Post("/network/tor/vanity/apply", adminHandler.APIConfigNetworkTorApplyVanity)
			ar.Post("/network/tor/import", adminHandler.APIConfigNetworkTorImport)
			ar.Get("/network/i2p", adminHandler.APIConfigNetworkI2P)
			ar.Patch("/network/i2p", adminHandler.APIConfigNetworkI2PSave)
			ar.Post("/network/i2p/validate", adminHandler.APIConfigNetworkI2PValidate)
			ar.Post("/network/i2p/regenerate", adminHandler.APIConfigNetworkI2PRegenerate)
			ar.Post("/network/i2p/restart", adminHandler.APIConfigNetworkI2PRestart)
			// Custom-domain administration API (PART 36). All actions are
			// available to server admins across user and organization domains.
			ar.Get("/domains", domainHandler.APIAdminListDomains)
			ar.Get("/domains/{domain}", domainHandler.APIAdminGetDomain)
			ar.Delete("/domains/{domain}", domainHandler.APIAdminDeleteDomain)
			ar.Post("/domains/{domain}/suspend", domainHandler.APIAdminSuspendDomain)
			ar.Post("/domains/{domain}/unsuspend", domainHandler.APIAdminUnsuspendDomain)
			ar.Post("/domains/{domain}/ssl/renew", domainHandler.APIAdminSSLRenew)
			// External identity provider (OIDC/LDAP/SAML) admin API (PART 34).
			for _, providerType := range []string{"oidc", "ldap", "saml"} {
				providerBase := "/security/auth/" + providerType + "/providers"
				ar.Get(providerBase, adminHandler.APIAuthProvidersList)
				ar.Post(providerBase, adminHandler.APIAuthProviderCreate)
				ar.Get(providerBase+"/{provider}", adminHandler.APIAuthProviderGet)
				ar.Patch(providerBase+"/{provider}", adminHandler.APIAuthProviderUpdate)
				ar.Delete(providerBase+"/{provider}", adminHandler.APIAuthProviderDelete)
				ar.Post(providerBase+"/{provider}/test", adminHandler.APIAuthProviderTest)
				if providerType == "saml" {
					ar.Get(providerBase+"/{provider}/metadata", adminHandler.APIAdminSAMLMetadata)
					ar.Post(providerBase+"/{provider}/certificate", adminHandler.APIUpdateSAMLCertificate)
				}
			}
		})

		// URL management endpoints (require Bearer auth per spec)
		r.Group(func(ar chi.Router) {
			ar.Use(bearerMiddleware)
			ar.Use(MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods }))
			ar.Get("/urls", urlHandler.ListURLs)
			ar.Post("/urls", urlHandler.CreateURL)
			ar.Patch("/urls/{code}", urlHandler.UpdateURL)
			ar.Delete("/urls/{code}", urlHandler.DeleteURL)
		})

		// Public read endpoints
		r.Get("/urls/{code}", urlHandler.GetURL)
		r.Get("/urls/{code}/stats", urlHandler.Stats)
		r.With(bearerMiddleware, MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods })).Get("/resources/resolve/{name}", urlHandler.ResolveResourceName)

		// QR code endpoints
		r.Get("/qr/{code}", qrHandler.GenerateQR)

		// Users API — /api/v1/users/*
		r.With(bearerMiddleware, MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods })).Get("/users", userHandler.APIProfile)
		r.With(bearerMiddleware, MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods })).Patch("/users", userHandler.APIUpdateProfile)
		r.Route("/users", func(ar chi.Router) {
			ar.Use(bearerMiddleware)
			ar.Use(BearerUserContextMiddleware(authService))
			ar.Use(MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods }))
			ar.Post("/reauthenticate", userHandler.APIReauthenticate)
			ar.Post("/reauthenticate/passkey/challenge", userHandler.APIReauthenticationPasskeyChallenge)
			ar.Post("/data/export", userHandler.APIRequestDataExport)
			ar.Get("/data/export/{export_id}", userHandler.APIDownloadUserDataExport)
			ar.Get("/data/requests/{request_id}", userHandler.APIGetUserDataRequest)
			ar.Post("/data/delete", userHandler.APIRequestDataDeletion)
			ar.Post("/data/delete/{request_id}/cancel", userHandler.APICancelUserDataDeletion)
			if s.config.Server.Features.Federation.Enabled {
				ar.Post("/urls/{code}/federation", federationHandler.Publish)
			}
			userSecurityAPIHandler := handler.NewUserSecurityHandler(authService, totpService, qrService, emailService, webauthnSvc, s.renderer, s.config)
			userSecurityAPIHandler.SetMFARequirement(func() bool { return s.config.User.Auth.Require2FA })
			userSecurityAPIHandler.SetMFAAllowed(func() bool { return s.config.User.Auth.Allow2FA })
			userSecurityAPIHandler.SetNotificationService(notificationService)
			userSecurityAPIHandler.SetAuditService(auditService)
			ar.Get("/notifications", userHandler.APINotifications)
			ar.Get("/notifications/ws", userHandler.APIUserNotificationWebSocket)
			ar.Delete("/notifications", userHandler.APINotifications)
			ar.Post("/notifications/{notification_id}/read", userHandler.APINotifications)
			ar.Post("/notifications/read-all", userHandler.APINotifications)
			ar.Get("/notifications/preferences", userHandler.APINotificationPreferences)
			ar.Patch("/notifications/preferences", userHandler.APINotificationPreferences)
			// URL-scoped resources let the CLI select its own user context explicitly.
			ar.With(urlHandler.ScopeUserURLs).Get("/{username}/urls", urlHandler.ListURLs)
			ar.With(urlHandler.ScopeUserURLs).Post("/{username}/urls", urlHandler.CreateURL)
			ar.With(urlHandler.ScopeUserURLs).Get("/{username}/urls/{code}", urlHandler.GetURL)
			ar.With(urlHandler.ScopeUserURLs).Get("/{username}/urls/{code}/stats", urlHandler.Stats)
			ar.With(urlHandler.ScopeUserURLs).Patch("/{username}/urls/{code}", urlHandler.UpdateURL)
			ar.With(urlHandler.ScopeUserURLs).Delete("/{username}/urls/{code}", urlHandler.DeleteURL)
			// Current user profile, tokens, settings, and security per PART 14.
			ar.Get("/tokens", userHandler.APITokens)
			ar.Post("/tokens", userHandler.APICreateToken)
			ar.Get("/tokens/{token_id}", userHandler.APIGetToken)
			ar.Delete("/tokens/{token_id}", userHandler.APIRevokeToken)
			ar.Post("/tokens/{token_id}/rotate", userHandler.APIRotateToken)
			ar.Get("/settings", userHandler.APISettings)
			ar.Patch("/settings", userHandler.APIUpdateSettings)
			ar.Get("/settings/privacy", userHandler.APIPrivacySettings)
			ar.Patch("/settings/privacy", userHandler.APIUpdatePrivacySettings)
			ar.Get("/settings/appearance", userHandler.APIAppearanceSettings)
			ar.Patch("/settings/appearance", userHandler.APIUpdateAppearanceSettings)
			ar.Get("/consents", userHandler.APIUserConsents)
			ar.Patch("/consents", userHandler.APIUpdateUserConsents)
			ar.Post("/consents/import", userHandler.APIImportUserConsents)
			ar.Get("/avatar", userHandler.APIUserAvatar)
			ar.Post("/avatar", userHandler.APIUploadUserAvatar)
			ar.Patch("/avatar", userHandler.APIUpdateUserAvatar)
			ar.Delete("/avatar", userHandler.APIResetUserAvatar)
			ar.Get("/security", userHandler.APISecurity)
			ar.Post("/security/password", userSecurityAPIHandler.APIChangePassword)
			ar.Get("/security/sessions", userSecurityAPIHandler.APISessions)
			ar.Delete("/security/sessions/{session_id}", userSecurityAPIHandler.APIRevokeSession)
			ar.Get("/security/2fa", userSecurityAPIHandler.API2FAStatus)
			ar.Post("/security/2fa/start", userSecurityAPIHandler.APITOTPStart)
			ar.Post("/security/2fa/verify", userSecurityAPIHandler.APITOTPVerify)
			ar.Post("/security/2fa/disable", userSecurityAPIHandler.APITOTPDisable)
			ar.Get("/security/recovery", userSecurityAPIHandler.APIRecoveryStatus)
			ar.Post("/security/recovery/regenerate", userSecurityAPIHandler.APIRecoveryRegenerate)
			ar.Get("/security/passkeys", userSecurityAPIHandler.APIPasskeys)
			ar.Post("/security/passkeys/registration/start", userSecurityAPIHandler.APIStartPasskeyRegistration)
			ar.Post("/security/passkeys/registration/complete", userSecurityAPIHandler.APICompletePasskeyRegistration)
			ar.Post("/security/recovery-keys/ack", userSecurityAPIHandler.APIAcknowledgeRecoveryKeys)
			ar.Delete("/security/passkeys/{passkey_id}", userSecurityAPIHandler.APIRevokePasskey)
			// Bulk URL operations
			ar.Get("/urls/export", bulkHandler.Export)
			ar.Post("/urls/import", bulkHandler.Import)
			// Custom domains (PART 36) — CRUD parity with /users/domains web routes.
			// Add + verify are rate limited; verify triggers an outbound DNS lookup.
			ar.Get("/domains", domainHandler.APIListUserDomains)
			ar.With(RateLimitMiddleware(rateLimiter)).Post("/domains", domainHandler.APIAddUserDomain)
			ar.Get("/domains/{domain}", domainHandler.APIGetUserDomain)
			ar.With(RateLimitMiddleware(rateLimiter)).Post("/domains/{domain}/subdomains", domainHandler.APISetUserDomainSubdomains)
			ar.With(RateLimitMiddleware(rateLimiter)).Post("/domains/{domain}/web", domainHandler.APISetUserDomainWeb)
			ar.Get("/domains/{domain}/dns", domainHandler.APIUserDomainDNS)
			ar.Get("/domains/{domain}/ssl", domainHandler.APIUserDomainSSL)
			ar.With(RateLimitMiddleware(rateLimiter)).Post("/domains/{domain}/ssl", domainHandler.APIUserDomainSSLConfigure)
			ar.With(RateLimitMiddleware(rateLimiter)).Post("/domains/{domain}/ssl/renew", domainHandler.APIUserDomainSSLRenew)
			ar.Delete("/domains/{domain}", domainHandler.APIDeleteUserDomain)
			ar.With(RateLimitMiddleware(rateLimiter)).Post("/domains/{domain}/verify", domainHandler.APIVerifyUserDomain)
			ar.Get("/{username}", userHandler.APIPublicProfile)
		})

		// Customer billing API — account ownership is derived from the authenticated user.
		r.Post("/billing/webhooks/{provider}", adminHandler.BillingWebhook)
		r.Route("/billing", func(ar chi.Router) {
			ar.Use(bearerMiddleware)
			ar.Use(BearerUserContextMiddleware(authService))
			ar.Use(MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods }))
			ar.Get("/accounts", userHandler.APIUserBillingAccount)
			ar.Post("/accounts", userHandler.APIUserBillingAccount)
			ar.Get("/accounts/{account_id}", userHandler.APIUserBillingAccount)
			ar.Patch("/accounts/{account_id}", userHandler.APIUserBillingAccount)
			ar.Get("/accounts/{account_id}/export", userHandler.APIUserBillingAccountExport)
			ar.Get("/accounts/{account_id}/subscriptions", userHandler.APIUserBillingSubscriptions)
			ar.Post("/accounts/{account_id}/subscriptions", userHandler.APIUserBillingSubscriptions)
			ar.Get("/accounts/{account_id}/usage", userHandler.APIUserBillingUsage)
			ar.Get("/accounts/{account_id}/invoices", userHandler.APIUserBillingInvoices)
			ar.Get("/accounts/{account_id}/payment-methods", userHandler.APIUserBillingPaymentMethods)
			ar.Post("/accounts/{account_id}/payment-methods", userHandler.APIUserBillingPaymentMethods)
			ar.Post("/accounts/{account_id}/payment-method-setups", userHandler.APIUserBillingPaymentMethodSetup)
			ar.Get("/invoices/{invoice_id}", userHandler.APIUserBillingInvoice)
			ar.Get("/invoices/{invoice_id}/export", userHandler.APIUserBillingInvoiceExport)
			ar.Delete("/payment-methods/{method_id}", userHandler.APIUserBillingPaymentMethodDelete)
			ar.Get("/subscriptions/{subscription_id}", userHandler.APIUserBillingSubscription)
			ar.Patch("/subscriptions/{subscription_id}", userHandler.APIUserBillingSubscription)
			ar.Delete("/subscriptions/{subscription_id}", userHandler.APIUserBillingSubscription)
			ar.Post("/subscriptions/{subscription_id}/cancel", userHandler.APIUserBillingCancel)
			ar.Post("/subscriptions/{subscription_id}/resume", userHandler.APIUserBillingResume)
		})

		// Orgs API — /api/v1/orgs/*
		r.Get("/orgs/{slug}/avatar", orgHandler.APIOrgAvatar)
		r.Route("/orgs", func(ar chi.Router) {
			ar.Use(bearerMiddleware)
			ar.Use(BearerUserContextMiddleware(authService))
			ar.Use(MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods }))
			// Scoped link CRUD is authorized by org membership, independent of the token's default context.
			ar.With(urlHandler.ScopeOrgURLs).Get("/{slug}/urls", urlHandler.ListURLs)
			ar.With(urlHandler.ScopeOrgURLs).Post("/{slug}/urls", urlHandler.CreateURL)
			ar.With(urlHandler.ScopeOrgURLs).Get("/{slug}/urls/{code}", urlHandler.GetURL)
			ar.With(urlHandler.ScopeOrgURLs).Get("/{slug}/urls/{code}/stats", urlHandler.Stats)
			ar.With(urlHandler.ScopeOrgURLs).Patch("/{slug}/urls/{code}", urlHandler.UpdateURL)
			ar.With(urlHandler.ScopeOrgURLs).Delete("/{slug}/urls/{code}", urlHandler.DeleteURL)
			ar.Post("/{slug}/avatar", orgHandler.APIUploadOrgAvatar)
			ar.Patch("/{slug}/avatar", orgHandler.APIUpdateOrgAvatar)
			ar.Delete("/{slug}/avatar", orgHandler.APIResetOrgAvatar)
			ar.Get("/{slug}", orgHandler.APIGetOrg)
			ar.Patch("/{slug}", orgHandler.APIUpdateOrg)
			ar.Delete("/{slug}", orgHandler.APIDeleteOrg)
			ar.Get("/{slug}/settings", orgHandler.APIOrgSettings)
			ar.Patch("/{slug}/settings", orgHandler.APIUpdateOrg)
			ar.Get("/{slug}/security/sessions", orgHandler.APIOrgSessions)
			ar.Get("/{slug}/email", orgHandler.APIOrgEmailRead)
			ar.Put("/{slug}/email", orgHandler.APIOrgEmail)
			ar.Get("/{slug}/email/preferences", orgHandler.APIOrgEmailPreferences)
			ar.Put("/{slug}/email/preferences", orgHandler.APIOrgEmailPreferences)
			ar.Delete("/{slug}/security/sessions/{session_id}", orgHandler.APIRevokeOrgSession)
			ar.Get("/{slug}/members", orgHandler.APIGetMembers)
			ar.Post("/{slug}/members", orgHandler.APIAddOrgMember)
			ar.Get("/{slug}/members/{member_id}", orgHandler.APIGetOrgMember)
			ar.Patch("/{slug}/members/{member_id}", orgHandler.APIUpdateOrgMember)
			ar.Delete("/{slug}/members/{member_id}", orgHandler.APIRemoveOrgMember)
			ar.Get("/{slug}/security/audit", orgHandler.APIOrgAudit)
			ar.Post("/{slug}/security/audit/export", orgHandler.APIOrgAuditExport)
			ar.Get("/{slug}/security/audit/export/{export_id}", orgHandler.APIGetOrgAuditExport)
			ar.Get("/{slug}/security/audit/retention", orgHandler.APIOrgAuditRetention)
			ar.Patch("/{slug}/security/audit/retention", orgHandler.APIOrgAuditRetention)

			// Org-membership invites (owner/admin only) per PART 35.
			ar.Get("/{slug}/invites", orgHandler.APIListOrgInvites)
			ar.Post("/{slug}/invites", orgHandler.APICreateOrgInvite)
			ar.Delete("/{slug}/invites/{inviteID}", orgHandler.APIRevokeOrgInvite)
			// Org-scoped API tokens (PART 35)
			ar.Get("/{slug}/tokens", orgHandler.APIListOrgTokens)
			ar.Post("/{slug}/tokens", orgHandler.APICreateOrgToken)
			ar.Get("/{slug}/tokens/{tokenID}", orgHandler.APIGetOrgToken)
			ar.Delete("/{slug}/tokens/{tokenID}", orgHandler.APIRevokeOrgToken)
			ar.Post("/{slug}/tokens/{tokenID}/rotate", orgHandler.APIRotateOrgToken)
			ar.Post("/invite/accept/{token}", orgHandler.APIAcceptOrgInvite)
			// Org ownership transfer (PART 35)
			ar.Post("/{slug}/transfer", orgHandler.APITransferOrgOwnership)
			// Org custom domains (PART 36) — CRUD parity with /orgs/{slug}/domains.
			// Add + verify are rate limited; verify triggers an outbound DNS lookup.
			ar.Get("/{slug}/domains", domainHandler.APIListOrgDomains)
			ar.With(RateLimitMiddleware(rateLimiter)).Post("/{slug}/domains", domainHandler.APIAddOrgDomain)
			ar.Get("/{slug}/domains/{domain}", domainHandler.APIGetOrgDomain)
			ar.With(RateLimitMiddleware(rateLimiter)).Post("/{slug}/domains/{domain}/subdomains", domainHandler.APISetOrgDomainSubdomains)
			ar.With(RateLimitMiddleware(rateLimiter)).Post("/{slug}/domains/{domain}/web", domainHandler.APISetOrgDomainWeb)
			ar.Get("/{slug}/domains/{domain}/dns", domainHandler.APIOrgDomainDNS)
			ar.Get("/{slug}/domains/{domain}/ssl", domainHandler.APIOrgDomainSSL)
			ar.With(RateLimitMiddleware(rateLimiter)).Post("/{slug}/domains/{domain}/ssl", domainHandler.APIOrgDomainSSLConfigure)
			ar.With(RateLimitMiddleware(rateLimiter)).Post("/{slug}/domains/{domain}/ssl/renew", domainHandler.APIOrgDomainSSLRenew)
			ar.Delete("/{slug}/domains/{domain}", domainHandler.APIDeleteOrgDomain)
			ar.With(RateLimitMiddleware(rateLimiter)).Post("/{slug}/domains/{domain}/verify", domainHandler.APIVerifyOrgDomain)
		})
		r.With(bearerMiddleware, BearerUserContextMiddleware(authService), MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods })).Get("/orgs", orgHandler.APIListOrgs)
		r.With(bearerMiddleware, BearerUserContextMiddleware(authService), MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods })).Post("/orgs", orgHandler.APICreateOrg)
	})

	// MCP is a stateless authenticated API endpoint at the versioned route and
	// both direct aliases. Tool calls re-enter the router with the same Bearer
	// credential so existing authorization and route middleware remain active.
	mcpHandler := s.mcpHandler(s.config.Server.APIBasePath(), tokenService)
	mcpRoute := s.router.With(RateLimitMiddleware(rateLimiter), SecurityHeadersMiddlewareForConfig(s.config.Server.SSL.Enabled, s.mode.IsDevelopment(), s.config.Server.APIBasePath(), s.config.Server.Tracking, s.config.Web, s.config, &s.webHeaders))
	mcpRoute.Post(s.config.Server.APIBasePath()+"/server/mcp", mcpHandler.ServeHTTP)
	mcpRoute.Post("/api/mcp", mcpHandler.ServeHTTP)
	mcpRoute.Post("/mcp", mcpHandler.ServeHTTP)

	// Root handler
	s.router.Get("/", s.handleRoot)

	// Web URL creation — PRG (Post/Redirect/Get) for progressive enhancement
	// without JavaScript per AI.md PART 16. Guest creation follows the
	// operator's URL policy; every submission still passes CSRF and rate limits.
	createURLRoute := s.router.With(CSRFMiddlewareWithSecrets(s.config.Server.APIBasePath(), s.config, s.store, s.log))
	if s.config.Caslink.URL.AllowAnonymousCreation {
		createURLRoute.With(OptionalUserAuthMiddleware(authService), MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods })).Post("/urls", urlHandler.WebCreateURL)
	} else {
		createURLRoute.With(UserAuthMiddleware(authService), MFARequirementMiddleware(authService, adminPath, s.config.Server.APIBasePath(), func() bool { return s.config.Server.Security.MFA.Enabled }, func() bool { return s.config.User.Auth.Require2FA }, func() []string { return s.config.Server.Security.MFA.Methods })).Post("/urls", urlHandler.WebCreateURL)
	}

	// SEO endpoints — registered before the short-URL catch-all so they are
	// served directly and never treated as short codes.
	s.router.Get("/robots.txt", s.robotsTxt)
	s.router.Get("/sitemap.xml", s.sitemapXML)

	// Short URL redirect (must be last to not catch other routes). POST is
	// accepted for the same code so a password-protected link's unlock form
	// (progressive enhancement / no-JS, PART 16) submits back to the same URL.
	s.router.Get("/{code}", urlHandler.RedirectURL)
	s.router.Post("/{code}", urlHandler.RedirectURL)
	if err := registerAIResponseContracts(s.routeRegistry, s.config.Server.APIBasePath(), adminPath, s.config.Server.Orgs.Enabled, s.config.Server.Orgs.NormalizedCreationMode()); err != nil {
		return err
	}
	return nil
}

func registerAIResponseContracts(registry *routecontract.Registry, apiBasePath, adminPath string, orgsEnabled bool, orgCreationMode string) error {
	contracts := []struct {
		method   string
		path     string
		response any
		status   int
	}{
		{http.MethodGet, "/api/autodiscover", handler.AutodiscoverSuccessResponse{}, http.StatusOK},
		{http.MethodGet, apiBasePath, handler.AutodiscoverSuccessResponse{}, http.StatusOK},
		{http.MethodGet, "/api/healthz", handler.HealthResponse{}, http.StatusOK},
		{http.MethodGet, apiBasePath + "/server/healthz", handler.HealthResponse{}, http.StatusOK},
		{http.MethodGet, apiBasePath + "/server/healthz.txt", handler.HealthResponse{}, http.StatusOK},
		{http.MethodGet, apiBasePath + "/server/" + adminPath + "/setup", handler.SetupStatusResponse{}, http.StatusOK},
		{http.MethodPost, apiBasePath + "/server/" + adminPath + "/admins/invite", handler.AdminInviteCreatedResponse{}, http.StatusCreated},
		{http.MethodGet, apiBasePath + "/server/" + adminPath + "/admins/invites", []handler.AdminInviteSummary{}, http.StatusOK},
		{http.MethodDelete, apiBasePath + "/server/" + adminPath + "/admins/invites/{id}", handler.InviteRevokedResponse{}, http.StatusOK},
		{http.MethodGet, apiBasePath + "/server/auth/invite/server/{token}", handler.AdminInviteValidationResponse{}, http.StatusOK},
		{http.MethodPost, apiBasePath + "/server/auth/invite/server/{token}", handler.AdminInviteAcceptanceResponse{}, http.StatusCreated},
		{http.MethodGet, apiBasePath + "/server/auth/invite/user/{token}", handler.UserInviteValidationResponse{}, http.StatusOK},
		{http.MethodPost, apiBasePath + "/server/auth/invite/user/{token}", handler.UserInviteAcceptanceResponse{}, http.StatusCreated},
		{http.MethodGet, apiBasePath + "/server/" + adminPath + "/users/invites", []handler.UserInviteSummary{}, http.StatusOK},
		{http.MethodPost, apiBasePath + "/server/" + adminPath + "/users/invites", handler.UserInviteCreatedResponse{}, http.StatusCreated},
		{http.MethodGet, apiBasePath + "/server/" + adminPath + "/users/invites/{id}", handler.UserInviteSummary{}, http.StatusOK},
		{http.MethodDelete, apiBasePath + "/server/" + adminPath + "/users/invites/{id}", handler.InviteRevokedResponse{}, http.StatusOK},
		{http.MethodPost, apiBasePath + "/server/" + adminPath + "/admins/{username}/disable", handler.AdminStatusChangeResponse{}, http.StatusOK},
		{http.MethodPost, apiBasePath + "/server/" + adminPath + "/admins/{username}/enable", handler.AdminStatusChangeResponse{}, http.StatusOK},
		{http.MethodPost, apiBasePath + "/server/" + adminPath + "/moderation/users/{id}/disable", handler.ModerationUserStatusResponse{}, http.StatusOK},
		{http.MethodPost, apiBasePath + "/server/" + adminPath + "/moderation/users/{id}/enable", handler.ModerationUserStatusResponse{}, http.StatusOK},
		{http.MethodPost, apiBasePath + "/server/" + adminPath + "/security/blocked-ips/bulk", handler.IPBlockBulkResponse{}, http.StatusOK},
		{http.MethodGet, apiBasePath + "/server/" + adminPath + "/nodes", handler.ClusterNodesResponse{}, http.StatusOK},
		{http.MethodPost, apiBasePath + "/server/" + adminPath + "/nodes/tokens", handler.ClusterJoinTokenCreatedResponse{}, http.StatusCreated},
		{http.MethodGet, apiBasePath + "/server/" + adminPath + "/nodes/{node}", handler.ClusterNodeDetailResponse{}, http.StatusOK},
		{http.MethodGet, apiBasePath + "/server/" + adminPath + "/nodes/settings", service.NodeIdentity{}, http.StatusOK},
		{http.MethodPost, apiBasePath + "/server/" + adminPath + "/nodes/leave", handler.ClusterLeaveResponse{}, http.StatusOK},
	}
	if orgsEnabled {
		orgsPath := apiBasePath + "/server/" + adminPath + "/moderation/orgs"
		contracts = append(contracts,
			struct {
				method   string
				path     string
				response any
				status   int
			}{http.MethodGet, orgsPath, handler.ModerationOrganizationListResponse{}, http.StatusOK},
			struct {
				method   string
				path     string
				response any
				status   int
			}{http.MethodGet, orgsPath + "/{slug}", service.ModerationOrganization{}, http.StatusOK},
			struct {
				method   string
				path     string
				response any
				status   int
			}{http.MethodDelete, orgsPath + "/{slug}", handler.ModerationOrganizationDeleteResponse{}, http.StatusAccepted},
			struct {
				method   string
				path     string
				response any
				status   int
			}{http.MethodPost, orgsPath + "/{slug}/disable", handler.ModerationOrganizationStatusResponse{}, http.StatusOK},
			struct {
				method   string
				path     string
				response any
				status   int
			}{http.MethodPost, orgsPath + "/{slug}/enable", handler.ModerationOrganizationStatusResponse{}, http.StatusOK},
		)
		if orgCreationMode != "disabled" {
			contracts = append(contracts, struct {
				method   string
				path     string
				response any
				status   int
			}{http.MethodPost, orgsPath, service.ModerationOrganization{}, http.StatusCreated})
		}
		if orgCreationMode == "invite" {
			contracts = append(contracts,
				struct {
					method   string
					path     string
					response any
					status   int
				}{http.MethodGet, orgsPath + "/invites", handler.ModerationOrgInviteListResponse{}, http.StatusOK},
				struct {
					method   string
					path     string
					response any
					status   int
				}{http.MethodPost, orgsPath + "/invites", handler.ModerationOrgInviteCreatedResponse{}, http.StatusCreated},
				struct {
					method   string
					path     string
					response any
					status   int
				}{http.MethodDelete, orgsPath + "/invites/{invite_id}", handler.ModerationOrgInviteRevokedResponse{}, http.StatusOK},
			)
		}
	}
	for _, contract := range contracts {
		if err := registry.SetResponseContract(contract.method, contract.path, contract.response, "", "", "", contract.status); err != nil {
			return fmt.Errorf("register response contract for %s %s: %w", contract.method, contract.path, err)
		}
	}
	return nil
}

// wellKnownSecurityTxt serves RFC 9116 security.txt at /.well-known/security.txt.
// Contact and policy URLs are derived from the server config.
func (s *Server) wellKnownSecurityTxt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	onion := ""
	if s.torManager != nil {
		onion = s.torManager.OnionAddress()
	}
	torRequest := s.isTorRequest(r)
	if torRequest {
		w.Header().Set("Cache-Control", "no-store")
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	securityContacts := []string{}
	if value, found, err := s.store.GetConfigValue("web.security.contact"); err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	} else if found {
		if err := json.Unmarshal([]byte(value), &securityContacts); err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
	}
	expires := time.Now().UTC().AddDate(1, 0, 0)
	if value, found, err := s.store.GetConfigValue("web.security.expires"); err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	} else if found {
		parsed, parseErr := time.Parse(time.RFC3339, value)
		if parseErr != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
		expires = parsed
	}
	baseURL := s.baseURL(r)
	if torRequest {
		baseURL = "http://" + onion
	}
	w.WriteHeader(http.StatusOK)
	if !torRequest {
		if _, err := fmt.Fprintln(w, "Contact: https://github.com/webappsgo/caslink/security/advisories/new"); err != nil {
			return
		}
	}
	if _, err := fmt.Fprintf(w, "Contact: %s/server/contact?security_id=%s\n", baseURL, s.securityID(time.Now())); err != nil {
		return
	}
	if len(securityContacts) > 0 {
		for _, contact := range securityContacts {
			if _, err := fmt.Fprintf(w, "Contact: %s\n", contact); err != nil {
				return
			}
		}
	} else {
		contactEmail := s.config.Server.Contact.Security.Email
		if torRequest {
			contactEmail = s.config.Server.Tor.ContactEmail
		}
		if email := contactEmail; email != "" {
			if _, err := fmt.Fprintf(w, "Contact: mailto:%s\n", email); err != nil {
				return
			}
		}
	}
	if _, err := fmt.Fprintf(w, "Policy: %s/server/security/policy\n", baseURL); err != nil {
		return
	}
	if _, err := fmt.Fprintf(w, "Expires: %s\n", expires.UTC().Format(time.RFC3339)); err != nil {
		return
	}
	if s.pgpManager != nil {
		if _, err := s.pgpManager.PublicKey(); err == nil {
			if _, err := fmt.Fprintf(w, "Encryption: %s/.well-known/pgp-key.asc\n", baseURL); err != nil {
				return
			}
		}
	}
}

func (s *Server) isTorRequest(r *http.Request) bool {
	if s.torManager == nil {
		return false
	}
	onion := s.torManager.OnionAddress()
	if onion == "" {
		return false
	}
	host := r.Host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), onion)
}

func (s *Server) isI2PRequest(r *http.Request) bool {
	if s.i2pManager == nil {
		return false
	}
	status := s.i2pManager.Status()
	if status.State != i2psvc.StateRunning || status.EepsiteAddress == "" {
		return false
	}
	address := status.EepsiteAddress
	host := r.Host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), address)
}

func (s *Server) wellKnownPGPKey(w http.ResponseWriter, r *http.Request) {
	if s.pgpManager == nil {
		http.NotFound(w, r)
		return
	}
	key, err := s.pgpManager.PublicKey()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(key)
}

func (s *Server) securityID(now time.Time) string {
	window := now.Unix() / 172800
	installationSecret, _, _ := s.installationSecretsSnapshot()
	mac := hmac.New(sha256.New, installationSecret)
	_, _ = fmt.Fprint(mac, window)
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

// wellKnownChangePassword redirects per the W3C change-password well-known URL spec.
// Logged-in users go to the password-change page; others go to the reset flow.
func (s *Server) wellKnownChangePassword(w http.ResponseWriter, r *http.Request) {
	authService := s.newAuthService()
	if cookie, err := r.Cookie(authService.SessionCookieName("user")); err == nil && cookie.Value != "" {
		if _, sessionErr := authService.ValidateUserSession(r.Context(), cookie.Value); sessionErr == nil {
			http.Redirect(w, r, "/users/security/password", http.StatusFound)
			return
		}
	}
	http.Redirect(w, r, "/server/auth/password/forgot", http.StatusFound)
}

// Present makes the active HTTP-01 or TLS-ALPN-01 proof available through the
// server's existing listeners while lego performs synchronous certificate work.
func (s *Server) Present(_ context.Context, domain, token, keyAuth string) error {
	s.acmeChallengeMu.Lock()
	defer s.acmeChallengeMu.Unlock()
	switch s.config.Server.SSL.LetsEncrypt.Challenge {
	case "http-01", "":
		if s.acmeHTTPChallenges == nil {
			s.acmeHTTPChallenges = make(map[string]string)
		}
		s.acmeHTTPChallenges[token] = keyAuth
	case "tls-alpn-01":
		cert, err := tlsalpn01.ChallengeCert(domain, keyAuth)
		if err != nil {
			return fmt.Errorf("create TLS-ALPN challenge certificate: %w", err)
		}
		if s.acmeTLSChallenges == nil {
			s.acmeTLSChallenges = make(map[string]*tls.Certificate)
		}
		s.acmeTLSChallenges[strings.ToLower(domain)] = cert
	default:
		return fmt.Errorf("unsupported ACME challenge %q", s.config.Server.SSL.LetsEncrypt.Challenge)
	}
	return nil
}

// CleanUp removes the proof after the CA has completed its challenge check.
func (s *Server) CleanUp(_ context.Context, domain, token, _ string) error {
	s.acmeChallengeMu.Lock()
	delete(s.acmeHTTPChallenges, token)
	delete(s.acmeTLSChallenges, strings.ToLower(domain))
	s.acmeChallengeMu.Unlock()
	return nil
}

func (s *Server) tlsALPNChallengeCertificate(domain string) *tls.Certificate {
	s.acmeChallengeMu.RLock()
	defer s.acmeChallengeMu.RUnlock()
	return s.acmeTLSChallenges[strings.ToLower(domain)]
}

// wellKnownACMEChallenge handles /.well-known/acme-challenge/{token} for
// Let's Encrypt HTTP-01 validation through the existing HTTP listener.
func (s *Server) wellKnownACMEChallenge(w http.ResponseWriter, r *http.Request) {
	if response, ok := s.acmeHTTPChallenge(chi.URLParam(r, "token")); ok {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, response)
		return
	}
	if s.acmeManager != nil {
		// autocert.Manager.HTTPHandler wraps http.NotFound for non-challenge
		// paths; for /.well-known/acme-challenge/{token} it writes the key
		// authorisation token required by the ACME CA.
		s.acmeManager.HTTPHandler(nil).ServeHTTP(w, r)
		return
	}
	http.NotFound(w, r)
}

func (s *Server) acmeHTTPChallenge(token string) (string, bool) {
	s.acmeChallengeMu.RLock()
	defer s.acmeChallengeMu.RUnlock()
	response, ok := s.acmeHTTPChallenges[token]
	return response, ok
}

// baseURL returns the scheme + host base URL for the current request, honouring
// X-Forwarded-Proto and X-Forwarded-Host headers set by trusted reverse proxies.
func (s *Server) baseURL(r *http.Request) string {
	scheme := config.RequestProto(r)
	if s.isTorRequest(r) {
		prefix := strings.TrimRight(config.NormalizeBaseURL(s.config.Server.BaseURL), "/")
		return "http://" + s.torManager.OnionAddress() + prefix
	}
	if s.isI2PRequest(r) {
		prefix := strings.TrimRight(config.NormalizeBaseURL(s.config.Server.BaseURL), "/")
		return "http://" + s.i2pManager.Status().EepsiteAddress + prefix
	}
	host := config.RequestAuthorityConfigured(r, s.config, s.config.Server.EffectivePortForProto(scheme))
	if host == "" {
		return ""
	}
	return scheme + "://" + host + strings.TrimRight(config.RequestBaseURL(r, s.config.Server.BaseURL), "/")
}

// robotsTxt generates and serves /robots.txt dynamically.
// The admin path is kept private; the API and all other public pages are allowed.
func (s *Server) robotsTxt(w http.ResponseWriter, r *http.Request) {
	baseURL := s.baseURL(r)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	allow, deny, err := s.crawlerRules()
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if _, err := fmt.Fprintln(w, "User-agent: *"); err != nil {
		return
	}
	for _, path := range allow {
		if _, err := fmt.Fprintf(w, "Allow: %s\n", path); err != nil {
			return
		}
	}
	for _, path := range deny {
		if _, err := fmt.Fprintf(w, "Disallow: %s\n", path); err != nil {
			return
		}
	}
	if _, err := fmt.Fprintf(w, "Sitemap: %s/sitemap.xml\n", baseURL); err != nil {
		return
	}
}

func (s *Server) crawlerRules() ([]string, []string, error) {
	adminPath := s.config.Server.AdminPath
	if adminPath == "" {
		adminPath = "administration"
	}
	allow := []string{"/", "/api"}
	deny := []string{"/server/" + adminPath}
	for key, target := range map[string]*[]string{"web.robots.allow": &allow, "web.robots.deny": &deny} {
		value, found, err := s.store.GetConfigValue(key)
		if err != nil {
			return nil, nil, err
		}
		if found {
			if err := json.Unmarshal([]byte(value), target); err != nil {
				return nil, nil, err
			}
		}
	}
	for _, rule := range append(append([]string{}, allow...), deny...) {
		if rule == "" || !strings.HasPrefix(rule, "/") || strings.ContainsAny(rule, "\r\n") {
			return nil, nil, fmt.Errorf("invalid crawler rule")
		}
	}
	return allow, deny, nil
}

func crawlerPathAllowed(path string, allow, deny []string) bool {
	bestLength := -1
	allowed := false
	for _, rules := range []struct {
		values []string
		allow  bool
	}{{allow, true}, {deny, false}} {
		for _, rule := range rules.values {
			if strings.HasPrefix(path, rule) && len(rule) >= bestLength {
				if len(rule) > bestLength || rules.allow {
					bestLength = len(rule)
					allowed = rules.allow
				}
			}
		}
	}
	return allowed
}

// sitemapXML generates and serves /sitemap.xml with the static public pages.
func (s *Server) sitemapXML(w http.ResponseWriter, r *http.Request) {
	baseURL := s.baseURL(r)
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	allow, deny, err := s.crawlerRules()
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC().Format("2006-01-02")
	type page struct {
		path, changefreq, priority string
	}
	pages := []page{
		{"/", "daily", "1.0"},
		{"/server/about", "weekly", "0.8"},
		{"/server/help", "weekly", "0.8"},
		{"/server/privacy", "monthly", "0.5"},
		{"/server/terms", "monthly", "0.5"},
		{"/server/security", "weekly", "0.7"},
		{"/server/security/policy", "monthly", "0.5"},
		{"/server/help/mcp", "weekly", "0.7"},
		{"/server/docs/swagger", "weekly", "0.7"},
	}
	if _, err := fmt.Fprintln(w, `<?xml version="1.0" encoding="UTF-8"?>`); err != nil {
		return
	}
	if _, err := fmt.Fprintln(w, `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`); err != nil {
		return
	}
	for _, item := range pages {
		if !crawlerPathAllowed(item.path, allow, deny) {
			continue
		}
		if _, err := fmt.Fprintf(w, "  <url><loc>%s%s</loc><lastmod>%s</lastmod><changefreq>%s</changefreq><priority>%s</priority></url>\n", baseURL, item.path, now, item.changefreq, item.priority); err != nil {
			return
		}
	}
	if _, err := fmt.Fprintln(w, `</urlset>`); err != nil {
		return
	}
}

// handleRoot handles the root endpoint — redirects to the user dashboard when
// signed in, to login otherwise, or to the registered admin setup page first.
func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	authService := s.newAuthService()
	needsSetup, err := authService.NeedsSetup(ctx)
	if err == nil && needsSetup {
		adminPath := s.adminPath
		if adminPath == "" {
			adminPath = "administration"
		}
		http.Redirect(w, r, "/server/"+adminPath+"/setup", http.StatusFound)
		return
	}

	// Attach a valid user session to the landing page so signed-in users can
	// create a short link without navigating through the dashboard first.
	if cookie, err := r.Cookie(authService.SessionCookieName("user")); err == nil && cookie.Value != "" {
		if user, sessionErr := authService.ValidateUserSession(ctx, cookie.Value); sessionErr == nil {
			required, checkErr := authService.SessionMustChangePassword(ctx, "user", cookie.Value)
			if checkErr != nil {
				http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
				return
			}
			if required {
				http.Redirect(w, r, "/server/auth/login?password_change_required=1", http.StatusSeeOther)
				return
			}
			r = r.WithContext(context.WithValue(ctx, userContextKey, user))
		}
	}
	if s.homePage == nil {
		http.Error(w, i18n.Tr(r, "errors.maintenance_mode"), http.StatusServiceUnavailable)
		return
	}
	s.homePage(w, r)
}

// Start starts the HTTP server. afterBind, when non-nil, is invoked after all
// privileged ports are bound but before any traffic is served — this is where
// the caller drops root privileges (PART 8 step 6: bind privileged ports while
// still root, THEN drop). A nil afterBind skips the drop (used in tests).
func (s *Server) Start(address string, port int, afterBind func() error) error {
	if err := s.requireHTTPSCertificate(port, ServerListeners{}); err != nil {
		return err
	}
	return s.start(context.Background(), address, port, ServerListeners{}, afterBind, nil, true)
}

func (s *Server) serverTLSConfig() *tls.Config {
	challenge := s.config.Server.SSL.LetsEncrypt.Challenge
	useTLSALPN := s.acmeManager != nil && (challenge == "tls-alpn-01" || challenge == "")
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if useTLSALPN {
		tlsConfig.NextProtos = s.acmeManager.TLSConfig().NextProtos
	}
	tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if useTLSALPN {
			for _, protocol := range hello.SupportedProtos {
				if protocol == "acme-tls/1" {
					if cert := s.tlsALPNChallengeCertificate(hello.ServerName); cert != nil {
						return cert, nil
					}
					return s.acmeManager.GetCertificate(hello)
				}
			}
		}
		if s.domainService != nil && hello.ServerName != "" {
			if cert, err := s.domainService.CertificateFor(hello.Context(), hello.ServerName); err != nil {
				log.Printf("tls: DNS-01 cert lookup for %q failed, falling through to disk or autocert: %v", hello.ServerName, err)
			} else if cert != nil {
				return cert, nil
			}
		}
		if challenge == "dns-01" && s.config.Server.SSL.LetsEncrypt.Enabled {
			if cert := s.diskCertFor(hello.ServerName); cert != nil && cert.Leaf != nil && cert.Leaf.NotAfter.After(time.Now().Add(30*24*time.Hour)) {
				return cert, nil
			}
			cert, err := s.serverDNSCertificate(hello.Context(), hello.ServerName, false)
			if err != nil {
				if names := appssl.DNSProviderMissingVariables(err); len(names) > 0 {
					log.Printf("tls: DNS-01 certificate request for %q is missing provider variables: %s", hello.ServerName, strings.Join(names, ","))
				} else {
					log.Printf("tls: DNS-01 certificate request failed for %q", hello.ServerName)
				}
				return nil, err
			}
			return cert, nil
		}
		if cert := s.diskCertFor(hello.ServerName); cert != nil {
			return cert, nil
		}
		if s.acmeManager != nil {
			cert, err := s.acmeManager.GetCertificate(hello)
			if err != nil {
				return nil, err
			}
			if cert.Leaf == nil && len(cert.Certificate) > 0 {
				cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
				if err != nil {
					return nil, fmt.Errorf("parse ACME certificate leaf: %w", err)
				}
			}
			if cert.Leaf == nil {
				return nil, errors.New("ACME certificate has no parsed leaf")
			}
			if err := appssl.SaveTLSCertificate(s.configDir, hello.ServerName, *cert); err != nil {
				return nil, fmt.Errorf("persist app-managed ACME certificate: %w", err)
			}
			s.diskCerts.Delete(hello.ServerName)
			return cert, nil
		}
		return nil, fmt.Errorf("no TLS certificate available for %q", hello.ServerName)
	}
	return tlsConfig
}

func (s *Server) serverDNSCertificate(ctx context.Context, host string, force bool) (*tls.Certificate, error) {
	le := s.config.Server.SSL.LetsEncrypt
	if !le.Enabled || le.Challenge != "dns-01" {
		return nil, errors.New("DNS-01 certificate issuance is not enabled")
	}
	domains := append([]string(nil), le.Domains...)
	if len(domains) == 0 {
		domains = append(domains, s.config.Server.Domains...)
	}
	if len(domains) == 0 {
		if domain := config.StartupFQDN(nil, s.config.Server.Mode); domain != "" {
			domains = []string{domain}
		}
	}
	if !serverCertificateHostAllowed(host, domains) {
		return nil, fmt.Errorf("host %q is not a configured certificate domain", host)
	}
	s.serverSSLCertMu.Lock()
	defer s.serverSSLCertMu.Unlock()
	if !force {
		if cert := s.diskCertFor(host); cert != nil && cert.Leaf != nil && cert.Leaf.NotAfter.After(time.Now().Add(30*24*time.Hour)) {
			return cert, nil
		}
	}
	stored, err := config.DNSCredentialSecrets(s.configDir)
	if err != nil {
		return nil, errors.New("read encrypted DNS credentials")
	}
	key, err := appcrypto.DecodeKey(s.config.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		return nil, errors.New("DNS credential encryption key is unavailable")
	}
	credentials := make(map[string]string, len(stored))
	for name, value := range stored {
		credentials[name], err = config.DecryptSecretValue(key, value)
		if err != nil {
			return nil, errors.New("stored DNS credentials cannot be decrypted")
		}
	}
	email := le.Email
	if email == "" {
		email = s.config.Server.Contact.Admin.Email
	}
	if ctx == nil {
		ctx = context.Background()
	}
	issuanceDomains := append([]string(nil), domains...)
	if !strings.HasPrefix(host, "*.") {
		found := false
		for _, domain := range issuanceDomains {
			if strings.EqualFold(domain, host) {
				found = true
				break
			}
		}
		if !found {
			issuanceDomains = append(issuanceDomains, host)
		}
	}
	if _, err := appssl.IssueDNSCertificate(ctx, s.configDir, email, le.Staging, le.DNSProvider, credentials, issuanceDomains...); err != nil {
		return nil, err
	}
	if err := s.markDNSCredentialsValidated(ctx); err != nil && s.log != nil {
		s.log.Error.Printf("persist DNS credential validation timestamp: %v", err)
	}
	s.diskCerts.Delete(host)
	cert := s.diskCertFor(host)
	if cert == nil {
		return nil, errors.New("issued DNS certificate was not found in the app certificate directory")
	}
	return cert, nil
}

func (s *Server) serverACMECertificate(ctx context.Context, host string) (*tls.Certificate, error) {
	le := s.config.Server.SSL.LetsEncrypt
	if !le.Enabled {
		return nil, errors.New("let's encrypt is not enabled")
	}
	challengeType := le.Challenge
	if challengeType == "" {
		challengeType = "http-01"
	}
	if challengeType != "http-01" && challengeType != "tls-alpn-01" {
		return nil, fmt.Errorf("unsupported server certificate challenge %q", challengeType)
	}
	domains := append([]string(nil), le.Domains...)
	if len(domains) == 0 {
		domains = append(domains, s.config.Server.Domains...)
	}
	if len(domains) == 0 {
		if domain := config.StartupFQDN(nil, s.config.Server.Mode); domain != "" {
			domains = []string{domain}
		}
	}
	if !serverCertificateHostAllowed(host, domains) || strings.HasPrefix(host, "*.") {
		return nil, fmt.Errorf("host %q is not an eligible configured certificate domain", host)
	}
	email := le.Email
	if email == "" {
		email = s.config.Server.Contact.Admin.Email
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return s.withServerSSLCertLock(func() (*tls.Certificate, error) {
		issueCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		certificate, err := appssl.IssueChallengeCertificate(issueCtx, s.configDir, email, le.Staging, challengeType, s, host)
		if err != nil {
			return nil, err
		}
		s.diskCerts.Delete(host)
		return certificate, nil
	})
}

func (s *Server) withServerSSLCertLock(issue func() (*tls.Certificate, error)) (*tls.Certificate, error) {
	s.serverSSLCertMu.Lock()
	defer s.serverSSLCertMu.Unlock()
	return issue()
}

func (s *Server) markDNSCredentialsValidated(ctx context.Context) error {
	if s.store == nil {
		return errors.New("server database is unavailable")
	}
	value := time.Now().UTC().Format(time.RFC3339Nano)
	return s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO app_secrets (name,value,updated_at) VALUES ('dns_validated_at',?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, value, value)
		return err
	})
}

func serverCertificateHostAllowed(host string, domains []string) bool {
	for _, configured := range domains {
		configured = strings.TrimSpace(strings.ToLower(configured))
		if strings.EqualFold(host, configured) {
			return true
		}
		if strings.HasPrefix(configured, "*.") && strings.HasSuffix(strings.ToLower(host), configured[1:]) && strings.Count(host, ".") == strings.Count(configured, ".") {
			return true
		}
	}
	return false
}

func (s *Server) renewServerDNSCertificates(ctx context.Context) error {
	le := s.config.Server.SSL.LetsEncrypt
	if !le.Enabled {
		return nil
	}
	if le.Challenge != "dns-01" {
		if s.acmeManager == nil {
			return nil
		}
		domains := append([]string(nil), le.Domains...)
		if len(domains) == 0 {
			domains = append(domains, s.config.Server.Domains...)
		}
		if len(domains) == 0 {
			if host := config.StartupFQDN(nil, s.config.Server.Mode); host != "" {
				domains = []string{host}
			}
		}
		for _, domain := range domains {
			if strings.HasPrefix(domain, "*.") {
				continue
			}
			certificate := s.diskCertFor(domain)
			if certificate != nil && certificate.Leaf != nil && certificate.Leaf.NotAfter.After(time.Now().Add(30*24*time.Hour)) {
				continue
			}
			_, err := s.serverACMECertificate(ctx, domain)
			if err != nil {
				log.Printf("[scheduler] ssl_renewal: certificate renewal failed for %q", domain)
				return fmt.Errorf("scheduled certificate renewal failed for %q", domain)
			}
			if s.notificationService != nil {
				_ = s.notificationService.NotifyAdminsEvent(ctx, "ssl_renewed", "success", "SSL certificate renewed: "+domain, "The app-managed certificate has been renewed.")
			}
		}
		return nil
	}
	domains := append([]string(nil), le.Domains...)
	if len(domains) == 0 {
		domains = append(domains, s.config.Server.Domains...)
	}
	for _, domain := range domains {
		host := domain
		if strings.HasPrefix(host, "*.") {
			host = "renew-check" + strings.TrimPrefix(host, "*")
		}
		certificate := s.diskCertFor(host)
		if certificate != nil && certificate.Leaf != nil && certificate.Leaf.NotAfter.After(time.Now().Add(30*24*time.Hour)) {
			continue
		}
		if _, err := s.serverDNSCertificate(ctx, host, true); err != nil {
			if names := appssl.DNSProviderMissingVariables(err); len(names) > 0 {
				log.Printf("[scheduler] ssl_renewal: DNS provider variables missing for %q: %s", domain, strings.Join(names, ","))
			} else {
				log.Printf("[scheduler] ssl_renewal: DNS certificate renewal failed for %q", domain)
			}
			return fmt.Errorf("scheduled DNS certificate renewal failed for %q", domain)
		}
		if s.notificationService != nil {
			if notifyErr := s.notificationService.NotifyAdminsEvent(ctx, "ssl_renewed", "success", "SSL certificate renewed: "+domain, "The app-managed certificate has been renewed."); notifyErr != nil {
				log.Printf("[scheduler] ssl_renewal: could not queue success notification")
			}
		}
	}
	return nil
}

// ServerListeners holds sockets that the caller bound before startup.
// Unspecified privileged sockets are bound before afterBind; unprivileged
// sockets are bound after afterBind.
type ServerListeners struct {
	HTTP  net.Listener
	HTTPS net.Listener
}

// StartWithListener starts the server on a main HTTP listener already bound by
// the caller. Use StartWithListeners to provide the resolved bind address,
// ports, and any listeners that must be bound before dropping privileges.
func (s *Server) StartWithListener(ctx context.Context, listener net.Listener, afterBind func() error, ready chan<- struct{}) error {
	if listener == nil {
		return errors.New("server listener is required")
	}
	address, port, err := listenerAddress(listener)
	if err != nil {
		_ = listener.Close()
		return err
	}
	return s.StartWithListeners(ctx, address, port, ServerListeners{HTTP: listener}, afterBind, ready)
}

// StartWithListeners starts with an explicit bind address and HTTP port plus
// optional prebound HTTP and HTTPS sockets. Missing privileged sockets are
// bound before afterBind runs; missing unprivileged sockets are bound after it.
// TLS-ALPN challenge traffic uses the HTTPS listener and does not open another
// socket. It returns on context cancellation, restart, or an HTTP listener
// failure, and closes ready after the HTTP accept loop starts.
func (s *Server) StartWithListeners(ctx context.Context, address string, port int, listeners ServerListeners, afterBind func() error, ready chan<- struct{}) error {
	if ctx == nil {
		closeServerListeners(listeners)
		return errors.New("server start context is required")
	}
	if err := ctx.Err(); err != nil {
		closeServerListeners(listeners)
		return err
	}
	if listeners.HTTP != nil {
		listenerHost, listenerPort, err := listenerAddress(listeners.HTTP)
		if err != nil {
			closeServerListeners(listeners)
			return err
		}
		if address == "" {
			address = listenerHost
		} else if strings.Trim(address, "[]") != strings.Trim(listenerHost, "[]") {
			closeServerListeners(listeners)
			return fmt.Errorf("HTTP listener address %q does not match configured address %q", listenerHost, address)
		}
		if port == 0 {
			port = listenerPort
		} else if listenerPort != port {
			closeServerListeners(listeners)
			return fmt.Errorf("HTTP listener port %d does not match configured port %d", listenerPort, port)
		}
	}
	if listeners.HTTPS != nil {
		listenerHost, listenerPort, err := listenerAddress(listeners.HTTPS)
		if err != nil {
			closeServerListeners(listeners)
			return err
		}
		if address == "" {
			address = listenerHost
		} else if strings.Trim(address, "[]") != strings.Trim(listenerHost, "[]") {
			closeServerListeners(listeners)
			return fmt.Errorf("HTTPS listener address %q does not match configured address %q", listenerHost, address)
		}
		if httpsPort := s.config.Server.HTTPSPort; httpsPort > 0 && listenerPort != httpsPort {
			closeServerListeners(listeners)
			return fmt.Errorf("HTTPS listener port %d does not match configured port %d", listenerPort, httpsPort)
		}
	}
	if err := s.requireHTTPSCertificate(port, listeners); err != nil {
		closeServerListeners(listeners)
		return err
	}
	if s.maintenance != nil {
		return s.startMaintenance(ctx, address, port, listeners, ready)
	}
	return s.start(ctx, address, port, listeners, afterBind, ready, false)
}

func closeServerListeners(listeners ServerListeners) {
	for _, listener := range []net.Listener{listeners.HTTP, listeners.HTTPS} {
		if listener == nil {
			continue
		}
		_ = listener.Close()
	}
}

func listenerAddress(listener net.Listener) (string, int, error) {
	address, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return "", 0, fmt.Errorf("server listener address is invalid: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("server listener port %q is invalid", portText)
	}
	return address, port, nil
}

func (s *Server) start(ctx context.Context, address string, port int, listeners ServerListeners, afterBind func() error, ready chan<- struct{}, selectDefaultPort bool) error {
	if s.store != nil && s.store.ClusterEnabled() {
		snapshotCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		if err := s.syncClusterSharedSnapshot(snapshotCtx, true); err != nil && ctx.Err() == nil {
			log.Printf("[cluster] initial shared configuration sync failed")
		}
		cancel()
	}
	if s.store != nil && !s.store.ClusterEnabled() {
		go s.runRuntimeSecretRefresh(ctx)
	}
	if s.configDir != "" && s.configWatcher == nil {
		s.configWatcher = config.NewFileWatcher(s.configDir, filepath.Join(s.dataDir, "assets"), 0, s.handleWatchedConfigChange)
		watcherCtx, cancelWatcher := context.WithCancel(ctx)
		s.watcherCancel = cancelWatcher
		if err := s.configWatcher.Start(watcherCtx); err != nil {
			cancelWatcher()
			s.configWatcher = nil
			s.watcherCancel = nil
			log.Printf("configuration watcher could not start")
		}
	}
	httpsPort := s.config.Server.HTTPSPort
	// Auto-select port if not specified
	if port == 0 && selectDefaultPort {
		port = selectRandomPort()
		log.Printf("Auto-selected port: %d", port)
	}

	addr := net.JoinHostPort(strings.Trim(address, "[]"), strconv.Itoa(port))

	// Resolve timeouts from config (LimitsConfig); fall back to safe defaults.
	limits := s.config.Server.Limits
	readTimeout := time.Duration(limits.ReadTimeout) * time.Second
	writeTimeout := time.Duration(limits.WriteTimeout) * time.Second
	idleTimeout := time.Duration(limits.IdleTimeout) * time.Second
	if readTimeout <= 0 {
		readTimeout = 30 * time.Second
	}
	if writeTimeout <= 0 {
		writeTimeout = 30 * time.Second
	}
	if idleTimeout <= 0 {
		idleTimeout = 120 * time.Second
	}

	s.server = &http.Server{
		Addr:         addr,
		Handler:      s.router,
		ReadTimeout:  readTimeout,
		WriteTimeout: writeTimeout,
		IdleTimeout:  idleTimeout,
	}

	// Bind every privileged listener before dropping privileges. The same
	// resolved address is used for each listener, and no broader address is
	// substituted when a bind fails.
	ln := listeners.HTTP
	httpsLn := listeners.HTTPS
	var err error
	if ln == nil && port > 0 && port < 1024 {
		ln, err = net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("failed to bind %s: %w", addr, err)
		}
	}
	if httpsLn == nil && httpsPort > 0 && httpsPort < 1024 {
		httpsAddr := net.JoinHostPort(strings.Trim(address, "[]"), strconv.Itoa(httpsPort))
		httpsLn, err = net.Listen("tcp", httpsAddr)
		if err != nil {
			closeServerListeners(ServerListeners{HTTP: ln})
			return fmt.Errorf("failed to bind HTTPS %s: %w", httpsAddr, err)
		}
	}

	// TLS-ALPN challenges run on the HTTPS listener; this server never opens a
	// separate challenge socket (AI.md PART 15).
	useTLSALPN := s.acmeManager != nil &&
		(s.config.Server.SSL.LetsEncrypt.Challenge == "tls-alpn-01" ||
			s.config.Server.SSL.LetsEncrypt.Challenge == "")
	if useTLSALPN && httpsLn == nil && httpsPort == 0 && port != 443 && !s.config.Server.SSL.Enabled {
		closeServerListeners(ServerListeners{HTTP: ln})
		return errors.New("TLS-ALPN challenge requires an HTTPS listener")
	}
	if useTLSALPN {
		// PART 15 startup certificate discovery: log configured public domains
		// so operators can see a pre-existing certbot
		// or user-installed cert is being honoured rather than a new LE request.
		hosts := s.config.Server.SSL.LetsEncrypt.Domains
		if len(hosts) == 0 {
			hosts = s.config.Server.Domains
		}
		if len(hosts) == 0 {
			if host := config.StartupFQDN(nil, s.config.Server.Mode); host != "" {
				hosts = []string{host}
			}
		}
		for _, host := range hosts {
			if dc, ok := appssl.DiscoverCertificate(host, s.configDir); ok {
				renew := "auto-renew"
				if !dc.Source.CanAutoRenew() {
					renew = "no auto-renew (managed externally)"
				}
				log.Printf("tls: startup found %s certificate for %q at %s — %s", dc.Source, host, dc.CertPath, renew)
			} else {
				log.Printf("tls: no existing certificate for %q on disk — Let's Encrypt will be requested on first handshake", host)
			}
		}
	}

	// All privileged ports are bound. Drop privileges before binding any
	// configured unprivileged ports (AI.md PART 8 steps 8f-8h and 18).
	if afterBind != nil {
		if err := afterBind(); err != nil {
			log.Printf("Warning: could not drop privileges: %v", err)
		}
	}
	if ln == nil {
		ln, err = net.Listen("tcp", addr)
		if err != nil {
			closeServerListeners(ServerListeners{HTTP: httpsLn})
			return fmt.Errorf("failed to bind %s after privilege drop: %w", addr, err)
		}
	}
	if httpsPort > 0 && httpsLn == nil {
		httpsAddr := net.JoinHostPort(strings.Trim(address, "[]"), strconv.Itoa(httpsPort))
		httpsLn, err = net.Listen("tcp", httpsAddr)
		if err != nil {
			closeServerListeners(ServerListeners{HTTP: ln})
			return fmt.Errorf("failed to bind HTTPS %s after privilege drop: %w", httpsAddr, err)
		}
	}
	if tcpAddress, ok := ln.Addr().(*net.TCPAddr); ok {
		s.config.Server.ListenPort = tcpAddress.Port
		port = tcpAddress.Port
	}
	s.server.Addr = net.JoinHostPort(strings.Trim(address, "[]"), strconv.Itoa(port))
	if httpsLn != nil {
		if tcpAddress, ok := httpsLn.Addr().(*net.TCPAddr); ok {
			s.config.Server.TLSListenPort = tcpAddress.Port
		}
	}
	if httpsLn != nil {
		go func() {
			if err := s.server.Serve(tls.NewListener(httpsLn, s.serverTLSConfig())); err != nil && err != http.ErrServerClosed {
				log.Printf("HTTPS listener error: %v", err)
			}
		}()
	}

	// Write PID file after the drop (PART 8 step 12) so the file is owned by the
	// dropped user. Skip inside containers (PART 8): the runtime supervises the
	// process and a namespace-local PID is meaningless read across namespaces.
	if s.pidFile != "" && s.config.Server.PIDFile && !mode.IsContainer() {
		if err := paths.WritePIDFile(s.pidFile); err != nil {
			log.Printf("Warning: could not write PID file %s: %v", s.pidFile, err)
		}
	}

	// Initialise Tor hidden service (PART 32). TorManager.Start() is a no-op
	// when no Tor binary is found; it never returns an error in that case.
	torMgr := apktor.NewTorManager(context.Background(), port, &s.config.Server.Tor, s.configDir, s.dataDir, s.logDir)
	s.torManager = torMgr
	s.torHTTP = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name := range r.Header {
			if strings.HasPrefix(strings.ToLower(name), "x-tor-") {
				r.Header.Del(name)
			}
		}
		r = handler.WithTorCircuitID(r, apktor.CircuitID(r.RemoteAddr))
		s.router.ServeHTTP(w, r)
	}), ReadTimeout: s.server.ReadTimeout, WriteTimeout: s.server.WriteTimeout, IdleTimeout: s.server.IdleTimeout}
	torMgr.SetBackendListenerReady(func(listener net.Listener) error {
		go func() {
			if err := s.torHTTP.Serve(listener); err != nil && err != http.ErrServerClosed && !errors.Is(err, net.ErrClosed) {
				log.Printf("[tor] backend listener stopped: %v", err)
			}
		}()
		return nil
	})
	s.scheduler.SetTorChecker(torMgr)

	// Start scheduler
	s.scheduler.Start()
	if err := s.scheduler.RunNow("public_ip_refresh"); err != nil {
		log.Printf("[domain] initial public IP refresh was not queued: %v", err)
	}
	if s.store.ClusterEnabled() {
		clusterCtx, cancelCluster := context.WithCancel(context.Background())
		s.clusterCancel = cancelCluster
		clusterService := s.clusterService
		if clusterService == nil {
			clusterService = service.NewClusterService(s.store)
			s.clusterService = clusterService
		}
		clusterService.SetConfigDir(s.configDir)
		clusterService.SetDataDir(s.dataDir)
		clusterService.SetTorStatusProvider(func() service.ClusterTorStatus {
			if torMgr == nil {
				return service.ClusterTorStatus{Status: "unavailable"}
			}
			status := torMgr.AdminStatus()
			return service.ClusterTorStatus{
				Enabled: status.Enabled, Running: status.Running,
				Status: status.Status, OnionAddress: status.Hostname,
			}
		})
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-clusterCtx.Done():
					return
				case <-ticker.C:
				}
				if err := s.syncClusterSharedSnapshot(clusterCtx, false); err != nil && clusterCtx.Err() == nil {
					log.Printf("[cluster] shared configuration synchronization failed")
				}
			}
		}()
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				if err := clusterService.SyncSecrets(clusterCtx); err != nil && clusterCtx.Err() == nil {
					log.Printf("[cluster] secrets synchronization failed: %v", err)
				}
				select {
				case <-clusterCtx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
		go func() {
			ticker := time.NewTicker(30 * time.Second)
			defer ticker.Stop()
			started := time.Now().UTC()
			for {
				loadedVersions, refreshErr := s.refreshRuntimeSecrets(clusterCtx)
				if refreshErr != nil {
					log.Printf("[cluster] runtime secret refresh failed: %v", refreshErr)
				} else {
					clusterService.SetLoadedSecretVersions(loadedVersions)
				}
				joined, _, _ := config.GetSecretValue(s.configDir, "cluster.joined")
				var heartbeatErr error
				if joined == "true" {
					heartbeatErr = clusterService.RecordJoinedHeartbeat(clusterCtx, service.ClusterNodeID(), s.Version, s.CommitID, started)
				} else {
					heartbeatErr = clusterService.RecordHeartbeat(clusterCtx, service.ClusterNodeID(), s.Version, s.CommitID, started)
				}
				s.clusterHeartbeatOK.Store(heartbeatErr == nil)
				if errors.Is(heartbeatErr, service.ErrClusterNodeRemoved) {
					s.clusterRemoved.Store(true)
					leaveActive := clusterService.ClusterLeaveActive()
					if !leaveActive {
						completed, recoveryErr := clusterService.CompletePendingClusterLeave()
						if recoveryErr != nil {
							log.Printf("[cluster] self-removal recovery failed: %v", recoveryErr)
						} else if completed {
							if s.log != nil {
								s.log.Audit(logger.AuditEvent{Event: "cluster.removed_self_cleanup", Actor: logger.AuditActor{Type: "system"}, Target: &logger.AuditTarget{Type: "cluster_node", ID: "self"}, Result: "success", Details: "standalone SQLite export installed after interrupted self-removal"})
							}
							s.RequestRestart()
							return
						}
					}
					if leaveActive {
						select {
						case <-clusterCtx.Done():
							return
						case <-ticker.C:
						}
						continue
					}
					if config.ClusterLeavePending(s.configDir) {
						log.Printf("[cluster] interrupted self-removal remains gated until its verified export can be installed")
						select {
						case <-clusterCtx.Done():
							return
						case <-ticker.C:
						}
						continue
					}
					cleanupErr := config.ApplyStandaloneConfiguration(s.configDir)
					pgpErr := os.Remove(filepath.Join(s.configDir, "security", "pgp.priv.asc.enc"))
					if errors.Is(pgpErr, os.ErrNotExist) {
						pgpErr = nil
					}
					s.setInstallationSecrets(nil, nil, time.Time{})
					s.setOperatorHash(nil)
					s.config.Server.Security.SetRuntimeEncryptionKey("", 0)
					s.config.Server.Database = config.DatabaseConfig{Driver: "sqlite"}
					s.config.Server.Cache = config.CacheConfig{Type: "memory"}
					s.config.Server.Cluster = config.ClusterConfig{}
					cleanupFailed := cleanupErr != nil || pgpErr != nil
					if s.log != nil {
						result := "success"
						details := "node was removed; shared credentials were cleared"
						if cleanupFailed {
							result = "failure"
							details = "node was removed; local credential cleanup failed"
						}
						s.log.Audit(logger.AuditEvent{Event: "cluster.removed_self_cleanup", Actor: logger.AuditActor{Type: "system"}, Target: &logger.AuditTarget{Type: "cluster_node", ID: "self"}, Result: result, Details: details})
					}
					if cleanupErr != nil {
						log.Printf("[cluster] removed-node configuration cleanup failed: %v", cleanupErr)
					}
					if pgpErr != nil {
						log.Printf("[cluster] removed-node PGP key cleanup failed: %v", pgpErr)
					}
					s.scheduler.Stop()
					if s.webhookCancel != nil {
						s.webhookCancel()
					}
					if s.store != nil {
						_ = s.store.Close()
					}
					return
				}
				if heartbeatErr == nil && !clusterService.ClusterLeaveActive() && config.ClusterRemovalPending(s.configDir) {
					if err := config.ClearClusterLeavePending(s.configDir); err != nil {
						log.Printf("[cluster] clear interrupted leave marker: %v", err)
					} else if err := clusterService.DiscardClusterLeaveStage(); err != nil {
						log.Printf("[cluster] discard interrupted leave export: %v", err)
					}
				}
				select {
				case <-clusterCtx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	}
	webhookCtx, cancelWebhooks := context.WithCancel(context.Background())
	s.webhookCancel = cancelWebhooks
	s.webhookWG.Add(1)
	go func() {
		defer s.webhookWG.Done()
		s.webhookDispatcher.Run(webhookCtx)
	}()

	// Serve on the already-bound listener (bound as root above, served as the
	// dropped user).
	log.Printf("Server starting on %s (mode: %s)", addr, s.mode)
	serveLn := ln
	if httpsPort == 0 && (s.config.Server.SSL.Enabled || port == 443) {
		serveLn = tls.NewListener(ln, s.serverTLSConfig())
	}
	serverReady := make(chan struct{})
	serveErrors := serveOnListener(s.server, serveLn, serverReady)
	readyCtx, cancelReady := context.WithCancel(ctx)
	defer cancelReady()
	go func() {
		select {
		case <-serverReady:
			if ready != nil {
				close(ready)
			}
			if s.clusterJoinPending.Load() {
				go s.runAutomatedClusterJoin(readyCtx)
			}
			if state := s.pendingMaintenanceRecovery; state != nil {
				s.pendingMaintenanceRecovery = nil
				s.sendMaintenanceRecoveryEmail("operator_restart", state.Since, s.currentHealthStatus())
			}
		case <-readyCtx.Done():
		}
	}()

	// I2P starts only after the clearnet HTTP listener is serving. Its callback
	// binds the dedicated loopback listener and starts its HTTP accept loop before
	// the SAM STREAM FORWARD command is issued.
	s.i2pHTTP = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name := range r.Header {
			if strings.HasPrefix(strings.ToLower(name), "x-i2p-") {
				r.Header.Del(name)
			}
		}
		s.router.ServeHTTP(w, r)
	}), ReadTimeout: s.server.ReadTimeout, WriteTimeout: s.server.WriteTimeout, IdleTimeout: s.server.IdleTimeout}
	s.i2pManager.SetBackendListenerReady(func(listener net.Listener) error {
		go func() {
			if err := s.i2pHTTP.Serve(listener); err != nil && err != http.ErrServerClosed && !errors.Is(err, net.ErrClosed) {
				log.Printf("[i2p] backend listener stopped: %v", err)
			}
		}()
		return nil
	})
	if err := s.i2pManager.Start(); err != nil {
		log.Printf("[i2p] startup error: %v", err)
	}

	// Start Tor hidden service after the HTTP listener is up.
	if err := s.torManager.Start(); err != nil {
		log.Printf("[tor] startup error: %v", err)
	}

	// Wait for interrupt signal
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)
	defer signal.Stop(quit)
	restart := false
	var serveErr error
	select {
	case <-quit:
	case <-ctx.Done():
	case <-s.restartRequested:
		restart = true
	case serveErr = <-serveErrors:
	}

	log.Println("Shutting down server...")
	shutdownContext, cancelShutdown := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelShutdown()
	var shutdownErr error
	if err := s.server.Shutdown(shutdownContext); err != nil {
		shutdownErr = fmt.Errorf("server shutdown failed: %w", err)
		_ = s.server.Close()
	}
	// Remove the PID file after listeners stop accepting new connections.
	if s.pidFile != "" && !mode.IsContainer() {
		paths.RemovePIDFile(s.pidFile)
	}

	// Stop child services after HTTP listeners have drained in-flight requests.
	if s.torManager != nil {
		if err := s.torManager.Stop(); err != nil {
			log.Printf("[tor] stop error: %v", err)
		}
	}
	if s.torHTTP != nil {
		if err := s.torHTTP.Shutdown(shutdownContext); err != nil {
			_ = s.torHTTP.Close()
		}
	}

	// Stop I2P sessions and the dedicated backend after public HTTP shutdown.
	if s.i2pManager != nil {
		if err := s.i2pManager.Close(); err != nil {
			log.Printf("[i2p] stop error: %v", err)
		}
	}
	if s.i2pHTTP != nil {
		if err := s.i2pHTTP.Shutdown(shutdownContext); err != nil {
			_ = s.i2pHTTP.Close()
		}
	}

	if s.clusterCancel != nil {
		s.clusterCancel()
	}

	// Stop scheduler
	s.scheduler.Stop()
	if s.webhookCancel != nil {
		s.webhookCancel()
		s.webhookWG.Wait()
	}
	if err := s.stopRateLimiter(); err != nil && shutdownErr == nil {
		shutdownErr = fmt.Errorf("rate-limit counter shutdown flush failed: %w", err)
	}

	if s.store != nil {
		if err := s.store.Close(); err != nil {
			log.Printf("Warning: store close error: %v", err)
		}
	}
	if restart {
		if err := s.applyPendingBackupRestore(); err != nil {
			return err
		}
	}

	log.Println("Server stopped")
	if restart {
		if s.updateRestart.Load() {
			return ErrUpdateRestartRequested
		}
		return ErrRestartRequested
	}
	if shutdownErr != nil {
		return shutdownErr
	}
	if serveErr != nil {
		return fmt.Errorf("server failed: %w", serveErr)
	}
	return nil
}

type readinessListener struct {
	net.Listener
	ready chan<- struct{}
	once  sync.Once
}

func (l *readinessListener) Accept() (net.Conn, error) {
	l.once.Do(func() {
		if l.ready != nil {
			close(l.ready)
		}
	})
	return l.Listener.Accept()
}

func serveOnListener(server *http.Server, listener net.Listener, ready chan<- struct{}) <-chan error {
	serveErrors := make(chan error, 1)
	go func() {
		err := server.Serve(&readinessListener{Listener: listener, ready: ready})
		if err != nil && err != http.ErrServerClosed && !errors.Is(err, net.ErrClosed) {
			serveErrors <- err
		}
	}()
	return serveErrors
}

var ErrRestartRequested = errors.New("server restart requested after cluster join")
var ErrUpdateRestartRequested = errors.New("server restart requested to apply staged update")

func (s *Server) queueBackupRestore(_ context.Context, name, password, scheduledPassword string) error {
	backupName := filepath.Base(name)
	if name == "" || (!filepath.IsAbs(name) && name != backupName) || backupName == "." || strings.ContainsAny(backupName, "/\\\x00") ||
		(!strings.HasSuffix(backupName, ".tar.gz") && !strings.HasSuffix(backupName, ".tar.gz.enc")) {
		return errors.New("invalid backup file name")
	}
	backupDir, err := filepath.Abs(s.config.Paths.Backup)
	if err != nil {
		return errors.New("backup directory is unavailable")
	}
	backupPath := filepath.Join(backupDir, backupName)
	if filepath.IsAbs(name) {
		requestedPath, absErr := filepath.Abs(name)
		if absErr != nil || requestedPath != backupPath {
			return errors.New("backup file is outside the configured backup directory")
		}
	}
	info, err := os.Lstat(backupPath)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("backup file is unavailable")
	}
	if strings.HasSuffix(backupPath, ".enc") && scheduledPassword == "" {
		return errors.New("encrypted restore requires a scheduled-backup password")
	}
	if !strings.HasSuffix(backupPath, ".enc") {
		scheduledPassword = ""
	}
	limits := backup.RestoreLimitsFromValues(s.config.Server.Restore.MaxArchiveSize, s.config.Server.Restore.MaxExpandedSize, s.config.Server.Restore.MaxFiles, s.config.Server.Restore.MaxPathLength)
	if err := backup.VerifyWithLimits(backupPath, password, limits); err != nil {
		return fmt.Errorf("backup verification failed: %w", err)
	}
	s.restoreMu.Lock()
	if s.pendingRestore != nil || !s.restoreMaintenance.CompareAndSwap(false, true) {
		s.restoreMu.Unlock()
		return errors.New("a restore is already in progress")
	}
	s.pendingRestore = func() error {
		secrets, err := backup.ReadAppSecrets(backupPath, password)
		if err != nil {
			return fmt.Errorf("read application secrets from backup: %w", err)
		}
		if err := backup.RunRestoreWithLimits(backupPath, s.configDir, s.dataDir, password, limits); err != nil {
			return err
		}
		cfg, err := config.LoadServerConfigFromDir(s.configDir)
		if err != nil {
			return fmt.Errorf("load restored configuration: %w", err)
		}
		db, err := store.OpenStoreWithResetCheck(cfg.Server.Database, cfg.Server.Cache, s.configDir, s.dataDir, s.config.Paths.Backup)
		if err != nil {
			return fmt.Errorf("open restored application database: %w", err)
		}
		defer func() { _ = db.Close() }()
		rows := make([]store.AppSecret, 0, len(secrets))
		for name, secret := range secrets {
			rows = append(rows, store.AppSecret{Name: name, Value: secret.Value, Version: secret.Version, UpdatedAt: secret.UpdatedAt})
		}
		if err := db.RestoreAppSecrets(context.Background(), rows); err != nil {
			return fmt.Errorf("restore application secrets: %w", err)
		}
		if scheduledPassword != "" {
			if err := config.SetBackupEncryptionPassword(s.configDir, cfg, scheduledPassword); err != nil {
				return fmt.Errorf("restore scheduled-backup password: %w", err)
			}
		}
		return nil
	}
	s.pendingRestoreName = backupName
	s.restoreMu.Unlock()
	if s.scheduler != nil {
		s.scheduler.Stop()
	}
	if s.clusterCancel != nil {
		s.clusterCancel()
	}
	if s.webhookCancel != nil {
		s.webhookCancel()
		s.webhookWG.Wait()
	}
	s.RequestUpdateRestart()
	return nil
}

func (s *Server) applyPendingBackupRestore() error {
	s.restoreMu.Lock()
	restore := s.pendingRestore
	backupName := s.pendingRestoreName
	s.pendingRestore = nil
	s.pendingRestoreName = ""
	s.restoreMu.Unlock()
	if restore == nil {
		return nil
	}
	if err := restore(); err != nil {
		if s.log != nil {
			s.log.Audit(logger.AuditEvent{Event: "backup.failed", Actor: logger.AuditActor{Type: "system"}, Target: &logger.AuditTarget{Type: "backup", ID: backupName}, Result: "failure", Reason: "restore_failed", Details: map[string]string{"error": err.Error()}})
		}
		return fmt.Errorf("restore verified backup: %w", err)
	}
	if s.log != nil {
		s.log.Audit(logger.AuditEvent{Event: "backup.restored", Actor: logger.AuditActor{Type: "admin"}, Target: &logger.AuditTarget{Type: "backup", ID: backupName}, Result: "success", Details: map[string]string{"filename": backupName}})
	}
	return nil
}

// RequestRestart asks Start to drain listeners and close the current service graph.
func (s *Server) RequestRestart() { s.restartOnce.Do(func() { close(s.restartRequested) }) }

// RequestUpdateRestart gracefully stops the server so a service supervisor can
// restart it and let the elevated startup phase apply the staged binary.
func (s *Server) RequestUpdateRestart() {
	s.updateRestart.Store(true)
	s.RequestRestart()
}

// NotifyUpdateInstalled records a version-scoped update event after the
// candidate has passed its first local readiness check.
func (s *Server) NotifyUpdateInstalled(ctx context.Context, previousVersion, newVersion string) error {
	if s.notificationService == nil {
		return errors.New("update notification service is unavailable")
	}
	if previousVersion == "" || newVersion == "" {
		return errors.New("update version details are required")
	}
	title := "Update installed: " + newVersion
	message := fmt.Sprintf("Server update completed from %s to %s.", previousVersion, newVersion)
	return s.notificationService.NotifyAdminsEvent(ctx, "update_installed", "success", title, message)
}

// NotifyUpdateRollback records the recovered failure after the previous
// binary starts successfully, without exposing install paths or secrets.
func (s *Server) NotifyUpdateRollback(ctx context.Context, previousVersion, attemptedVersion, failureStage, reason string) error {
	if s.store == nil || s.notificationService == nil {
		return errors.New("update rollback reporting services are unavailable")
	}
	if previousVersion == "" || attemptedVersion == "" || failureStage == "" || reason == "" || len(reason) > 256 {
		return errors.New("update rollback details are incomplete")
	}
	details, err := json.Marshal(map[string]string{
		"previous_version":  previousVersion,
		"attempted_version": attemptedVersion,
		"failure_stage":     failureStage,
		"reason":            reason,
	})
	if err != nil {
		return fmt.Errorf("encode update rollback details: %w", err)
	}
	audit := service.NewAuditService(s.store)
	for _, event := range []string{"update.rollback_started", "update.rolled_back"} {
		if err := audit.RecordEvent(ctx, nil, "system", event, "server.update", string(details), "", ""); err != nil {
			return fmt.Errorf("record %s audit event: %w", event, err)
		}
	}
	return s.NotifyUpdateRollbackNotification(ctx, previousVersion, attemptedVersion, failureStage, reason)
}

// NotifyUpdateRollbackNotification delivers the failure notice after the
// updater has already recorded the rollback audit events.
func (s *Server) NotifyUpdateRollbackNotification(ctx context.Context, previousVersion, attemptedVersion, failureStage, reason string) error {
	if s.notificationService == nil {
		return errors.New("update rollback notification service is unavailable")
	}
	if previousVersion == "" || attemptedVersion == "" || failureStage == "" || reason == "" || len(reason) > 256 {
		return errors.New("update rollback details are incomplete")
	}
	title := "Update failed: " + attemptedVersion
	message := fmt.Sprintf("Update %s failed during %s and was rolled back to %s: %s", attemptedVersion, failureStage, previousVersion, reason)
	if err := s.notificationService.NotifyAdminsEvent(ctx, "update_failed", "error", title, message); err != nil {
		return fmt.Errorf("notify Server Admins about update rollback: %w", err)
	}
	return nil
}

// NotifyUpdateFailed reports a staged update rejected before the installed
// binary was replaced. Details contain no filesystem paths or credentials.
func (s *Server) NotifyUpdateFailed(ctx context.Context, version, failureStage, reason string) error {
	if err := s.RecordUpdateFailedAudit(ctx, version, failureStage, reason); err != nil {
		return err
	}
	return s.NotifyUpdateFailedNotification(ctx, version, failureStage, reason)
}

// RecordUpdateFailedAudit records a pre-replacement failure without claiming
// that the candidate binary was installed or rolled back.
func (s *Server) RecordUpdateFailedAudit(ctx context.Context, version, failureStage, reason string) error {
	if s == nil || s.log == nil && s.store == nil {
		return errors.New("update failure audit service is unavailable")
	}
	if !safeUpdateFailureField(version, 64) || !safeUpdateFailureField(failureStage, 64) || !safeUpdateFailureField(reason, 256) {
		return errors.New("update failure details are invalid")
	}
	details, err := json.Marshal(map[string]string{
		"version":       version,
		"failure_stage": failureStage,
		"reason":        reason,
	})
	if err != nil {
		return fmt.Errorf("encode update failure details: %w", err)
	}
	if s.log != nil {
		_, err = s.log.AppendAudit(logger.AuditEvent{
			Event: "update.failed", Actor: logger.AuditActor{Type: "system"},
			Target: &logger.AuditTarget{Type: "server", ID: "update"}, Details: json.RawMessage(details), Result: "failure",
		})
	} else {
		err = service.NewAuditService(s.store).RecordEvent(ctx, nil, "system", "update.failed", "server.update", string(details), "", "")
	}
	if err != nil {
		return fmt.Errorf("record update.failed audit event: %w", err)
	}
	return nil
}

// NotifyUpdateFailedNotification sends the pre-replacement failure notice.
func (s *Server) NotifyUpdateFailedNotification(ctx context.Context, version, failureStage, reason string) error {
	if s == nil || s.notificationService == nil {
		return errors.New("update failure notification service is unavailable")
	}
	if !safeUpdateFailureField(version, 64) || !safeUpdateFailureField(failureStage, 64) || !safeUpdateFailureField(reason, 256) {
		return errors.New("update failure details are invalid")
	}
	title := "Update failed: " + version
	message := fmt.Sprintf("Update %s failed during %s: %s", version, failureStage, reason)
	if err := s.notificationService.NotifyAdminsEvent(ctx, "update_failed", "error", title, message); err != nil {
		return fmt.Errorf("notify Server Admins about failed update: %w", err)
	}
	return nil
}

func safeUpdateFailureField(value string, maxLength int) bool {
	if value == "" || len(value) > maxLength || strings.ContainsAny(value, "/\\\r\n\x00") || strings.Contains(value, "://") {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// ServeHTTP dispatches a request through the server's registered routes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	apiBasePath := ""
	if s.config != nil {
		apiBasePath = s.config.Server.APIBasePath()
	}
	if strings.HasSuffix(r.URL.Path, ".txt") && isAPIRequestPath(r.URL.Path, apiBasePath) &&
		(r.Method == http.MethodGet || r.Method == http.MethodHead) {
		canonicalPath := strings.TrimSuffix(r.URL.Path, ".txt")
		if canonicalPath != r.URL.Path && s.router.Match(chi.NewRouteContext(), r.Method, canonicalPath) {
			if route, ok := s.routeRegistry.RouteForRequest(r.Method, canonicalPath); ok && route.Binary != "" {
				request := r.Clone(context.WithValue(r.Context(), binaryTextNotFoundContextKey{}, true))
				s.router.ServeHTTP(w, request)
				return
			}
			request := r.Clone(context.WithValue(r.Context(), textRepresentationContextKey{}, true))
			request.URL.Path = canonicalPath
			request.URL.RawPath = ""
			request.Header.Set("Accept", "text/plain")
			s.router.ServeHTTP(w, request)
			return
		}
	}
	if shouldDispatchFrontendJSON(r, apiBasePath, s.config.Server.AdminPath) &&
		s.router.Match(chi.NewRouteContext(), r.Method, r.URL.Path) {
		pageRoute, _ := s.routeRegistry.RouteForRequest(r.Method, r.URL.Path)
		pairedMethod, apiPath := declaredFrontendAPIPath(pageRoute, r.URL.Path, apiBasePath)
		if pairedMethod != "" {
			r = r.Clone(r.Context())
			r.Method = pairedMethod
		}
		request := r.Clone(r.Context())
		request.URL.Path = apiPath
		request.URL.RawPath = ""
		w.Header().Add("Vary", "Accept")
		w.Header().Add("Vary", "User-Agent")
		if !s.router.Match(chi.NewRouteContext(), r.Method, apiPath) {
			request = request.WithContext(context.WithValue(request.Context(), frontendNotAcceptableContextKey{}, true))
		}
		s.router.ServeHTTP(w, request)
		return
	}
	s.router.ServeHTTP(w, r)
}

func (s *Server) stopConfigWatcher() error {
	if s.watcherCancel == nil {
		return nil
	}
	s.watcherCancel()
	s.watcherCancel = nil
	if s.configWatcher == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := s.configWatcher.Wait(ctx)
	s.configWatcher = nil
	if err != nil {
		return fmt.Errorf("stop configuration watcher: %w", err)
	}
	return nil
}

// Stop stops the HTTP server gracefully
func (s *Server) Stop() error {
	watcherErr := s.stopConfigWatcher()
	if s.clusterCancel != nil {
		s.clusterCancel()
	}
	if s.webhookCancel != nil {
		s.webhookCancel()
		s.webhookWG.Wait()
	}
	if s.torManager != nil {
		if err := s.torManager.Stop(); err != nil {
			return errors.Join(watcherErr, fmt.Errorf("stop Tor hidden service: %w", err))
		}
	}
	if s.torHTTP != nil {
		_ = s.torHTTP.Close()
	}
	rateLimitErr := s.stopRateLimiter()
	// Close database connections
	if s.store != nil {
		if err := s.store.Close(); err != nil {
			log.Printf("Warning: database close error: %v", err)
		}
	}

	if s.server == nil {
		return errors.Join(rateLimitErr, watcherErr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := s.server.Shutdown(ctx); err != nil {
		return errors.Join(err, watcherErr)
	}
	return errors.Join(rateLimitErr, watcherErr)
}

func (s *Server) stopRateLimiter() error {
	if s.rateLimiter == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return s.rateLimiter.Stop(ctx)
}

// selectRandomPort selects an unused port uniformly from the documented
// 64000-64999 range, scanning the full range from a random starting point.
func selectRandomPort() int {
	const firstPort, portCount = 64000, 1000
	start := 0
	if offset, err := crand.Int(crand.Reader, big.NewInt(portCount)); err == nil {
		start = int(offset.Int64())
	}
	for i := 0; i < portCount; i++ {
		port := firstPort + (start+i)%portCount
		if isPortAvailable(port) {
			return port
		}
	}

	// Fallback to any available port
	return 0
}

// SelectRandomPort selects a free default port for startup configuration.
func SelectRandomPort() int { return selectRandomPort() }

// isPortAvailable checks if a port is available
func isPortAvailable(port int) bool {
	addr := fmt.Sprintf(":%d", port)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	if err := listener.Close(); err != nil {
		return false
	}
	return true
}
