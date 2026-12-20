package scheduler

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/caslink/src/backup"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/geoip"
	appmetrics "github.com/webappsgo/caslink/src/metrics"
	"github.com/webappsgo/caslink/src/notify"
	"github.com/webappsgo/caslink/src/paths"
	"github.com/webappsgo/caslink/src/securitydata"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/securitykey"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/updater"
)

// torHealthChecker is a minimal interface for checking and restarting the Tor service.
// Using an interface breaks the circular import between scheduler ↔ tor packages.
type torHealthChecker interface {
	IsRunning() bool
	Restart() error
}

type i2pHealthChecker interface {
	IsRunning() bool
	Restart() error
}

// nonSkippableTasks are the critical tasks that must never be disabled via
// config or the admin panel (AI.md PART 19 "Built-in Tasks" — Skippable = No).
// addTasks forces them enabled; SetTaskEnabled refuses to disable them.
var nonSkippableTasks = map[string]bool{
	"session_cleanup":                true,
	"token_cleanup":                  true,
	"log_rotation":                   true,
	"ssl_renewal":                    true,
	"healthcheck_self":               true,
	"health_probe":                   true,
	"tor_health":                     true,
	"i2p_health":                     true,
	"cluster_heartbeat":              true,
	"cluster_prune":                  true,
	"saml_cert_rotation":             true,
	"security_cleanup":               true,
	"cookie_key_rotation":            true,
	"ip_block_cleanup":               true,
	"custom_domain_ssl_renewal":      true,
	"federation_sync":                true,
	"billing_provider_health":        true,
	"billing_reconciliation":         true,
	"billing_renewals":               true,
	"billing_manual_renewal_notices": true,
	"billing_subscription_notices":   true,
	"billing_usage_hourly":           true,
	"billing_usage_periods":          true,
	"privacy_request_worker":         true,
	"privacy_request_cleanup":        true,
	"csrf_secret_rotation":           true,
}

// task is one registered scheduled job, per AI.md PART 19 "Built-in Tasks".
type task struct {
	id            string
	name          string
	taskType      string // "global" (one node in cluster mode) or "local" (every node)
	schedule      string
	cron          *cronSchedule
	enabled       bool
	maxRetries    int
	retryDelay    time.Duration
	maxRetryDelay time.Duration
	timeout       time.Duration
	fn            func(ctx context.Context) error

	mu      sync.Mutex // guards running/nextRun/attempt — one goroutine touches a task at a time
	running bool
	nextRun time.Time
	attempt int // consecutive failure count since the last success, for backoff
}

// Scheduler manages background tasks. It is a self-contained replacement for
// github.com/robfig/cron/v3 per AI.md PART 19 ("NEVER Use External
// Schedulers" — "Exceptions (NONE)"): a time.Ticker loop, a hand-written
// cron-expression matcher (cronexpr.go), and persistent state in
// scheduler_tasks/scheduler_history (server.db).
type Scheduler struct {
	store  *store.Store
	cfg    config.SchedulerConfig
	tasks  []*task
	logger *log.Logger

	loc           *time.Location
	catchUpWindow time.Duration
	nodeID        string

	logDir              string // path to log directory for log_rotation; may be ""
	auditLogFile        string
	auditLogRotate      func() error
	logRotationMu       sync.RWMutex
	logRotationPolicies []config.LogRotationPolicy
	geoip               *geoip.Service // optional; nil → geoip_update is a no-op
	configDir           string         // for daily backup; may be ""
	dataDir             string         // for daily backup; may be ""
	backupDir           string         // for daily backup; "" disables automatic backups
	backupEncryptionKey []byte
	torChecker          torHealthChecker         // optional; nil → tor_health is a no-op
	i2pChecker          i2pHealthChecker         // nil → i2p_health is not registered
	blocklistSources    []config.BlocklistSource // empty → blocklist_update is a no-op
	blocklistManager    *service.BlocklistManager
	securityData        *securitydata.Manager
	complianceRequired  bool // true → scheduled backups must be encrypted or are skipped
	// disk-usage ceiling from server.maintenance.cleanup.disk_threshold
	backupDiskThreshold         int
	retention                   config.BackupRetentionConfig // applied to backupDir after a successful backup_daily run
	securityRetentionDays       int
	ipBlockHistoryRetentionDays int
	version                     string // running binary version, for update_check
	updateMu                    sync.RWMutex
	updateBuildEpoch            string
	startedAt                   time.Time
	clusterService              *service.ClusterService
	clusterPruneAfter           time.Duration
	federationSync              func(context.Context) error
	billingTask                 func(context.Context, string) error
	privacyRequestWorker        func(context.Context) error
	privacyRequestCleanup       func(context.Context) error
	samlRotation                func(context.Context) error
	healthProbe                 func(context.Context) error
	sslRenewer                  func(context.Context) error
	sslRenewalMu                sync.RWMutex
	organizationPurge           func(context.Context) error
	updateRestart               func()

	auditSvc      *service.AuditService  // optional; nil → task runs are not audit-logged
	metrics       *appmetrics.Metrics    // optional; nil → task runs are not recorded to Prometheus
	domainSvc     *service.DomainService // optional; nil → domain_verification is a no-op
	webhooks      *notify.WebhookDispatcher
	notifications *service.NotificationService
	keyservers    *securitykey.KeyserverPublisher

	stopCh     chan struct{}
	wg         sync.WaitGroup
	taskCtx    context.Context
	taskCancel context.CancelFunc
	forcedStop atomic.Bool
	stopWait   time.Duration
}

// TaskStatus is a read-only view of a scheduled task for operator diagnostics.
type TaskStatus struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Type     string    `json:"type"`
	Schedule string    `json:"schedule"`
	Enabled  bool      `json:"enabled"`
	Running  bool      `json:"running"`
	NextRun  time.Time `json:"next_run,omitempty"`
	Attempts int       `json:"attempts"`
}

// Status returns a snapshot of registered task state without exposing task
// errors, which may contain configuration values from the underlying error.
func (s *Scheduler) Status() []TaskStatus {
	if s == nil {
		return []TaskStatus{}
	}
	statuses := make([]TaskStatus, 0, len(s.tasks))
	for _, task := range s.tasks {
		task.mu.Lock()
		statuses = append(statuses, TaskStatus{
			ID: task.id, Name: task.name, Type: task.taskType,
			Schedule: task.schedule, Enabled: task.enabled,
			Running: task.running, NextRun: task.nextRun, Attempts: task.attempt,
		})
		task.mu.Unlock()
	}
	return statuses
}

// New creates a new scheduler bound to the given store. logDir is the
// directory containing application log files; pass "" to skip log rotation.
// configDir, dataDir, and backupDir are used by the daily backup task — pass
// "" for backupDir to disable automatic backups. geoSvc is optional — when
// nil the geoip_update task logs and skips. sec carries blocklist and CVE
// source configuration; pass a zero value to leave both update tasks as
// no-ops. complianceRequired mirrors cfg.Server.Compliance.Enabled per AI.md
// PART 22: when true, the scheduled daily backup only runs encrypted using
// the password stored in secrets.yml and skips with a logged warning
// otherwise. retention is
// cfg.Server.Backup.Retention, applied after every successful backup_daily
// run. sched is cfg.Server.Scheduler — the live schedule/enabled source of
// truth per AI.md PART 19 "Task Configuration". version is the running
// binary version, used by the update_check task.
func New(st *store.Store, logDir, configDir, dataDir, backupDir, version string, geoSvc *geoip.Service, sec config.SecurityConfig, complianceRequired bool, retention config.BackupRetentionConfig, sched config.SchedulerConfig, auditLogFiles ...string) *Scheduler {
	auditLogFile := "audit.log"
	if len(auditLogFiles) > 0 && strings.TrimSpace(auditLogFiles[0]) != "" {
		auditLogFile = auditLogFiles[0]
	}
	loc, err := time.LoadLocation(sched.Timezone)
	if err != nil || sched.Timezone == "" {
		loc = time.UTC
	}
	catchUp, err := time.ParseDuration(sched.CatchUpWindow)
	if err != nil || catchUp <= 0 {
		catchUp = time.Hour
	}
	ipBlockHistoryRetentionDays := sec.IPBlocks.HistoryRetentionDays
	if ipBlockHistoryRetentionDays < 1 || ipBlockHistoryRetentionDays > 3650 {
		ipBlockHistoryRetentionDays = 90
	}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "localhost"
	}

	clusterService := service.NewClusterService(st)
	clusterService.SetConfigDir(configDir)
	clusterService.SetDataDir(dataDir)
	taskCtx, taskCancel := context.WithCancel(context.Background())
	s := &Scheduler{
		store:                       st,
		cfg:                         sched,
		logger:                      log.New(io.Discard, "", 0),
		loc:                         loc,
		catchUpWindow:               catchUp,
		nodeID:                      hostname,
		startedAt:                   time.Now().UTC(),
		clusterService:              clusterService,
		clusterPruneAfter:           time.Hour,
		logDir:                      logDir,
		auditLogFile:                auditLogFile,
		geoip:                       geoSvc,
		configDir:                   configDir,
		dataDir:                     dataDir,
		backupDir:                   backupDir,
		backupEncryptionKey:         decodeBackupEncryptionKey(sec.EncryptionKey),
		blocklistSources:            sec.Blocklist.Sources,
		complianceRequired:          complianceRequired,
		backupDiskThreshold:         90,
		retention:                   retention,
		securityRetentionDays:       sec.Reports.RetentionDays,
		ipBlockHistoryRetentionDays: ipBlockHistoryRetentionDays,
		version:                     version,
		updateBuildEpoch:            sched.UpdateBuildEpoch,
		stopCh:                      make(chan struct{}),
		taskCtx:                     taskCtx,
		taskCancel:                  taskCancel,
		stopWait:                    30 * time.Second,
	}
	return s
}

// SetDataConfig wires the root data configuration after configuration loading.
func (s *Scheduler) SetDataConfig(data config.DataConfig) {
	s.securityData = securitydata.New(securitydata.Config{DataDir: s.dataDir,
		NVD:   securitydata.NVDConfig{Source: data.CVE.Source, APIKey: data.CVE.APIKey, FilterByCPE: data.CVE.FilterByCPE},
		Trivy: securitydata.TrivyConfig{Enabled: data.Trivy.Enabled, Source: data.Trivy.Source},
		Warnf: s.logf})
}

// DataHealthChecks reports freshness for the enabled external security datasets.
func (s *Scheduler) DataHealthChecks() map[string]string {
	if s == nil || s.securityData == nil {
		return map[string]string{"cve_nvd": "error"}
	}
	return s.securityData.HealthChecks()
}

func (s *Scheduler) DataHealthCheckOrder() []string {
	if s == nil || s.securityData == nil {
		return []string{"cve_nvd"}
	}
	return s.securityData.HealthCheckOrder()
}

// SetLogger directs scheduler messages to the application's file-only logger.
// A nil logger disables scheduler messages instead of sending them to console.
func (s *Scheduler) SetLogger(logger *log.Logger) {
	if logger == nil {
		s.logger = log.New(io.Discard, "", 0)
		return
	}
	s.logger = logger
}

func (s *Scheduler) logf(format string, args ...any) {
	if s.logger != nil {
		s.logger.Printf(format, args...)
	}
}

func (s *Scheduler) logln(args ...any) {
	if s.logger != nil {
		s.logger.Println(args...)
	}
}

// SetBackupDiskThreshold configures the disk-usage ceiling for scheduled backups.
func (s *Scheduler) SetBackupDiskThreshold(threshold int) {
	if threshold < 1 || threshold > 100 {
		threshold = 90
	}
	s.backupDiskThreshold = threshold
}

// SetLogRotationConfig applies the effective per-kind file rotation policies.
func (s *Scheduler) SetLogRotationConfig(logs config.LogsConfig) {
	policies := logs.LogRotationPolicies()
	s.logRotationMu.Lock()
	s.logRotationPolicies = policies
	s.logRotationMu.Unlock()
}

func (s *Scheduler) rotationPolicies() []config.LogRotationPolicy {
	s.logRotationMu.RLock()
	policies := append([]config.LogRotationPolicy(nil), s.logRotationPolicies...)
	s.logRotationMu.RUnlock()
	if len(policies) == 0 {
		policies = config.DefaultConfig().Logs.LogRotationPolicies()
	}
	return policies
}

func decodeBackupEncryptionKey(encoded string) []byte {
	key, err := appcrypto.DecodeKey(encoded)
	if err != nil {
		return nil
	}
	return key
}

// SetUpdateSettings replaces the live update policy without restarting the
// scheduler. Persisted values remain owned by server.update.
func (s *Scheduler) SetUpdateSettings(branch string, autoInstall bool, deferDays int) {
	s.updateMu.Lock()
	s.cfg.UpdateBranch = branch
	s.cfg.UpdateAutoInstall = autoInstall
	s.cfg.UpdateDeferDays = deferDays
	s.updateMu.Unlock()
}

// SetUpdateRestartCallback requests the graceful service restart after a
// privileged server update has been staged.
func (s *Scheduler) SetUpdateRestartCallback(restart func()) { s.updateRestart = restart }

// SetTorChecker wires an optional Tor health-checker after the scheduler has
// been created but before it is started. Safe to call from any goroutine
// as long as Start() has not yet been called.
func (s *Scheduler) SetTorChecker(tc torHealthChecker) {
	s.torChecker = tc
}

// SetI2PChecker enables the I2P health task for an enabled I2P feature.
func (s *Scheduler) SetI2PChecker(checker i2pHealthChecker) { s.i2pChecker = checker }

// SetWebhookDispatcher enables summary-only admin notifications for task failures.
func (s *Scheduler) SetWebhookDispatcher(dispatcher *notify.WebhookDispatcher) {
	s.webhooks = dispatcher
}

// SetNotificationService enables account-scoped administrative update events.
func (s *Scheduler) SetNotificationService(notifications *service.NotificationService) {
	s.notifications = notifications
}

// SetAuditService wires the audit-log writer after construction (mirrors
// SetTorChecker — server.go builds AuditService after the scheduler). When
// unset, task executions are simply not audit-logged.
func (s *Scheduler) SetAuditService(a *service.AuditService) {
	s.auditSvc = a
}

// SetAuditLogRotator wires the hash-chain-aware audit logger rotation path.
func (s *Scheduler) SetAuditLogRotator(rotate func() error) {
	s.auditLogRotate = rotate
}

// SetMetrics wires an optional Metrics instance after construction (mirrors
// SetAuditService/SetTorChecker). When nil (the default), scheduler_* metrics
// are simply not recorded.
func (s *Scheduler) SetMetrics(m *appmetrics.Metrics) {
	s.metrics = m
}

// SetDomainService wires the custom-domain service after construction (mirrors
// SetAuditService/SetMetrics — server.go builds DomainService alongside the
// other services). When nil (the default), the domain_verification task logs
// and skips, so the scheduler stays usable in builds without custom domains.
func (s *Scheduler) SetDomainService(d *service.DomainService) {
	s.domainSvc = d
}

// SetClusterPruneAfter updates the shared stale-node removal threshold.
func (s *Scheduler) SetClusterPruneAfter(threshold time.Duration) {
	s.clusterPruneAfter = threshold
}

// SetHealthProbe wires the cached health snapshot refresh before Start.
func (s *Scheduler) SetHealthProbe(probe func(context.Context) error) {
	s.healthProbe = probe
}

// retryPolicy returns the default (max_retries, retry_delay) from config,
// falling back to the AI.md PART 19 "Retry Policy" defaults.
func (s *Scheduler) retryPolicy() (int, time.Duration) {
	maxRetries := s.cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 3
	}
	delay, err := time.ParseDuration(s.cfg.RetryDelay)
	if err != nil || delay <= 0 {
		delay = 5 * time.Minute
	}
	return maxRetries, delay
}

// addTasks builds the task list per AI.md PART 19 → "Built-in Tasks
// (Required)" and "Cluster Mode Task Distribution". Schedules and
// enabled/disabled state come from cfg (server.yml / admin panel), never
// hardcoded, so the admin panel is the single source of truth.
func (s *Scheduler) addTasks() {
	maxRetries, retryDelay := s.retryPolicy()
	noRetry := func(t *task) *task { t.maxRetries = 0; return t }
	withRetry := func(t *task) *task { t.maxRetries = maxRetries; t.retryDelay = retryDelay; return t }

	defs := []*task{
		noRetry(&task{id: "session_cleanup", name: "Session Cleanup", taskType: "local",
			schedule: s.cfg.SessionCleanupCron, enabled: s.cfg.SessionCleanupEnabled, fn: s.cleanupSessions}),
		noRetry(&task{id: "token_cleanup", name: "Token Cleanup", taskType: "local",
			schedule: s.cfg.TokenCleanupCron, enabled: s.cfg.TokenCleanupEnabled, fn: s.cleanupTokens}),
		noRetry(&task{id: "security_cleanup", name: "Security Cleanup", taskType: "global",
			schedule: "30 3 * * *", enabled: true, fn: s.cleanupSecurityReports}),
		noRetry(&task{id: "cookie_key_rotation", name: "Cookie Key Rotation", taskType: "global",
			schedule: "20 3 * * *", enabled: true, fn: func(ctx context.Context) error {
				_, err := s.store.RotateCookieSigningKeyIfDue(ctx, time.Now().UTC(), 90*24*time.Hour, 7*24*time.Hour)
				return err
			}}),
		noRetry(&task{id: "ip_block_cleanup", name: "IP Block Cleanup", taskType: "local",
			schedule: "@every 1m", enabled: true, fn: s.cleanupExpiredIPBlocks}),
		noRetry(&task{id: "public_ip_refresh", name: "Public IP Refresh", taskType: "global",
			schedule: "@every 12h", enabled: true, fn: func(ctx context.Context) error {
				if s.domainSvc == nil {
					return nil
				}
				return s.domainSvc.RefreshPublicIPs(ctx)
			}}),
		noRetry(&task{id: "csrf_secret_rotation", name: "CSRF Secret Rotation", taskType: "global",
			schedule: "@every 24h", enabled: true, fn: func(ctx context.Context) error {
				_, err := s.store.RotateCSRFTokenSecretIfDue(ctx, time.Now().UTC(), 180*24*time.Hour, time.Hour)
				return err
			}}),
		noRetry(&task{id: "privacy_request_cleanup", name: "Privacy Request Cleanup", taskType: "global",
			schedule: "45 3 * * *", enabled: true, fn: func(ctx context.Context) error {
				if s.privacyRequestCleanup == nil {
					return nil
				}
				return s.privacyRequestCleanup(ctx)
			}}),
		noRetry(&task{id: "organization_retention_cleanup", name: "Organization Retention Cleanup", taskType: "global",
			schedule: "15 4 * * *", enabled: true, fn: func(ctx context.Context) error {
				if s.organizationPurge == nil {
					return nil
				}
				return s.organizationPurge(ctx)
			}}),
		&task{id: "privacy_request_worker", name: "Privacy Request Worker", taskType: "global",
			schedule: "@every 1m", enabled: true, maxRetries: 100000, retryDelay: time.Minute, maxRetryDelay: 24 * time.Hour, fn: func(ctx context.Context) error {
				if s.privacyRequestWorker == nil {
					return nil
				}
				return s.privacyRequestWorker(ctx)
			}},
		noRetry(&task{id: "keyserver_retry", name: "Security Keyserver Retry", taskType: "global",
			schedule: "@every 15m", enabled: true, fn: s.retryKeyservers}),
		noRetry(&task{id: "expire_urls", name: "Expire URLs", taskType: "local",
			schedule: s.cfg.ExpireURLsCron, enabled: s.cfg.ExpireURLsEnabled, fn: s.expireURLs}),
		noRetry(&task{id: "log_rotation", name: "Log Rotation", taskType: "local",
			schedule: s.cfg.LogRotationCron, enabled: s.cfg.LogRotationEnabled, fn: s.rotateLogs}),
		withRetry(&task{id: "backup_daily", name: "Backup Daily", taskType: "global",
			schedule: s.cfg.BackupCron, enabled: s.cfg.BackupEnabled, fn: s.runDailyBackup}),
		noRetry(&task{id: "backup_hourly", name: "Backup Hourly", taskType: "global",
			schedule: s.cfg.BackupHourlyCron, enabled: s.cfg.BackupHourlyEnabled, fn: s.runHourlyBackup}),
		withRetry(&task{id: "ssl_renewal", name: "SSL Renewal", taskType: "global",
			schedule: s.cfg.SSLRenewalCron, enabled: s.cfg.SSLRenewalEnabled, fn: s.renewSSL}),
		withRetry(&task{id: "geoip_update", name: "GeoIP Update", taskType: "global",
			schedule: s.cfg.GeoIPUpdateCron, enabled: s.cfg.GeoIPUpdateEnabled, fn: s.updateGeoIP}),
		withRetry(&task{id: "blocklist_update", name: "Blocklist Update", taskType: "global",
			schedule: s.cfg.BlocklistUpdateCron, enabled: s.cfg.BlocklistUpdateEnabled, fn: s.updateBlocklist}),
		withRetry(&task{id: "cve_update", name: "CVE Update", taskType: "global",
			schedule: s.cfg.CVEUpdateCron, enabled: s.cfg.CVEUpdateEnabled, fn: s.updateCVE}),
		noRetry(&task{id: "update_check", name: "Update Check", taskType: "global",
			schedule: s.cfg.UpdateCheckCron, enabled: s.cfg.UpdateCheckEnabled, fn: s.checkForUpdate}),
		noRetry(&task{id: "healthcheck_self", name: "Self Health Check", taskType: "local",
			schedule: s.cfg.HealthcheckCron, enabled: s.cfg.HealthcheckEnabled, fn: s.selfHealthCheck}),
		noRetry(&task{id: "health_probe", name: "Health Probe Refresh", taskType: "local",
			schedule: "@every 30s", enabled: true, fn: func(ctx context.Context) error {
				if s.healthProbe == nil {
					return nil
				}
				return s.healthProbe(ctx)
			}}),
		noRetry(&task{id: "database_check", name: "Database Connection Check", taskType: "local",
			schedule: "@every 1m", enabled: true, fn: s.checkDatabase}),
		noRetry(&task{id: "tor_health", name: "Tor Health", taskType: "local",
			schedule: s.cfg.TorHealthCron, enabled: s.cfg.TorHealthEnabled, fn: s.checkTorHealth}),
		withRetry(&task{id: "federation_sync", name: "Federation Sync", taskType: "global",
			schedule: "*/5 * * * *", enabled: s.federationSync != nil, fn: s.syncFederation}),
		withRetry(&task{id: "billing_provider_health", name: "Billing Provider Health", taskType: "global",
			schedule: "*/5 * * * *", enabled: s.billingTask != nil, fn: func(ctx context.Context) error { return s.runBillingTask(ctx, "billing_provider_health") }}),
		withRetry(&task{id: "billing_webhook_retry", name: "Billing Webhook Retry", taskType: "global",
			schedule: "*/15 * * * *", enabled: s.billingTask != nil, fn: func(ctx context.Context) error { return s.runBillingTask(ctx, "billing_webhook_retry") }}),
		withRetry(&task{id: "billing_reconciliation", name: "Billing Reconciliation", taskType: "global",
			schedule: "0 2 * * *", enabled: s.billingTask != nil, fn: func(ctx context.Context) error { return s.runBillingTask(ctx, "billing_reconciliation") }}),
		withRetry(&task{id: "billing_renewals", name: "Billing Renewals", taskType: "global",
			schedule: "0 0 * * *", enabled: s.billingTask != nil, fn: func(ctx context.Context) error { return s.runBillingTask(ctx, "billing_renewals") }}),
		withRetry(&task{id: "billing_manual_renewal_notices", name: "Billing Manual Renewal Notices", taskType: "global",
			schedule: "0 0 * * *", enabled: s.billingTask != nil, fn: func(ctx context.Context) error { return s.runBillingTask(ctx, "billing_manual_renewal_notices") }}),
		withRetry(&task{id: "billing_subscription_notices", name: "Billing Subscription Notices", taskType: "global",
			schedule: "0 0 * * *", enabled: s.billingTask != nil, fn: func(ctx context.Context) error { return s.runBillingTask(ctx, "billing_subscription_notices") }}),
		withRetry(&task{id: "billing_usage_hourly", name: "Billing Hourly Usage Aggregation", taskType: "global",
			schedule: "0 * * * *", enabled: s.billingTask != nil, fn: func(ctx context.Context) error { return s.runBillingTask(ctx, "billing_usage_hourly") }}),
		withRetry(&task{id: "billing_usage_periods", name: "Billing Period Usage Aggregation", taskType: "global",
			schedule: "0 1 * * *", enabled: s.billingTask != nil, fn: func(ctx context.Context) error { return s.runBillingTask(ctx, "billing_usage_periods") }}),
		withRetry(&task{id: "domain_verification", name: "Domain Verification", taskType: "global",
			schedule: s.cfg.DomainVerificationCron, enabled: s.cfg.DomainVerificationEnabled, fn: s.verifyDomains}),
		withRetry(&task{id: "custom_domain_ssl_renewal", name: "Custom Domain SSL Renewal", taskType: "global",
			schedule: s.cfg.CustomDomainSSLRenewalCron, enabled: s.cfg.CustomDomainSSLRenewalEnabled, fn: s.renewCustomDomainSSL}),
	}
	if s.i2pChecker != nil {
		defs = append(defs, noRetry(&task{id: "i2p_health", name: "I2P Health", taskType: "local", schedule: s.cfg.I2PHealthCron, enabled: s.cfg.I2PHealthEnabled, fn: s.checkI2PHealth}))
	}
	if s.samlRotation != nil {
		defs = append(defs, noRetry(&task{id: "saml_cert_rotation", name: "SAML Certificate Rotation", taskType: "global",
			schedule: "30 3 * * *", enabled: true, fn: s.runSAMLRotation}))
	}
	if s.store != nil && s.store.ClusterEnabled() {
		defs = append(defs,
			noRetry(&task{id: "cluster_heartbeat", name: "Cluster Heartbeat", taskType: "local",
				schedule: s.cfg.ClusterHeartbeatCron, enabled: s.cfg.ClusterHeartbeatEnabled, fn: s.clusterHeartbeat}),
			noRetry(&task{id: "cluster_prune", name: "Cluster Node Prune", taskType: "global",
				schedule: "@every 1m", enabled: true, fn: func(ctx context.Context) error {
					_, err := s.clusterService.PruneStaleNodes(ctx, s.clusterPruneAfter, s.auditSvc)
					return err
				}}),
		)
	}

	// Critical tasks are non-skippable (AI.md PART 19): they must never be
	// disabled via config or the admin panel, so force them enabled regardless
	// of the cfg value. Their schedules stay configurable except where a task's
	// contract fixes its cadence, such as cluster_prune.
	for _, t := range defs {
		if settings, ok := s.cfg.Tasks[t.id]; ok {
			if settings.Schedule != "" && t.id != "cluster_prune" {
				t.schedule = settings.Schedule
			}
			t.enabled = settings.Enabled
			if timeout, err := time.ParseDuration(settings.Timeout); err == nil && timeout > 0 {
				t.timeout = timeout
			} else {
				t.timeout = time.Hour
			}
			if t.id != "privacy_request_worker" {
				t.maxRetries = 0
			}
			if settings.RetryOnFail {
				t.maxRetries = 3
				delay, err := time.ParseDuration(settings.RetryDelay)
				if err != nil || delay <= 0 {
					delay = 5 * time.Minute
				}
				t.retryDelay = delay
			}
		}
		optionalHandlerMissing := (t.id == "federation_sync" && s.federationSync == nil) ||
			(strings.HasPrefix(t.id, "billing_") && s.billingTask == nil)
		if optionalHandlerMissing {
			t.enabled = false
		}
		if nonSkippableTasks[t.id] && !optionalHandlerMissing {
			t.enabled = true
		}
	}

	s.tasks = s.tasks[:0]
	for _, t := range defs {
		cs, err := parseCronSchedule(t.schedule)
		if err != nil {
			if nonSkippableTasks[t.id] {
				fallback := config.DefaultConfig().Server.Scheduler
				t.schedule = defaultScheduleForTask(t.id, fallback)
				cs, err = parseCronSchedule(t.schedule)
			}
			if err == nil {
				t.cron = cs
				s.tasks = append(s.tasks, t)
				continue
			}
			s.logf("[scheduler] addTasks: task %q has invalid schedule %q, skipping: %v", t.id, t.schedule, err)
			continue
		}
		t.cron = cs
		s.tasks = append(s.tasks, t)
	}
}

// SetKeyserverPublisher enables durable retries for security public-key uploads.
func (s *Scheduler) SetKeyserverPublisher(publisher *securitykey.KeyserverPublisher) {
	s.keyservers = publisher
}

func (s *Scheduler) retryKeyservers(ctx context.Context) error {
	if s.keyservers == nil || s.configDir == "" {
		return nil
	}
	retryErr := s.keyservers.RetryDue(ctx, filepath.Join(s.configDir, "security", "pgp.pub.asc"))
	meta, found, err := s.store.GetSecurityPGPMetadata(ctx)
	if err != nil {
		return errors.Join(retryErr, fmt.Errorf("load PGP metadata after keyserver retry: %w", err))
	}
	if found {
		encoded, marshalErr := json.Marshal(s.keyservers.Publications(meta.Fingerprint))
		if marshalErr != nil {
			return errors.Join(retryErr, marshalErr)
		}
		if string(encoded) != meta.KeyserversPublished {
			meta.KeyserversPublished = string(encoded)
			if saveErr := s.store.SaveSecurityPGPMetadata(ctx, meta); saveErr != nil {
				return errors.Join(retryErr, fmt.Errorf("save keyserver publication timestamps: %w", saveErr))
			}
		}
	}
	return retryErr
}

func defaultScheduleForTask(id string, cfg config.SchedulerConfig) string {
	switch id {
	case "session_cleanup":
		return cfg.SessionCleanupCron
	case "token_cleanup":
		return cfg.TokenCleanupCron
	case "privacy_request_worker":
		return "@every 1m"
	case "privacy_request_cleanup":
		return "45 3 * * *"
	case "ip_block_cleanup":
		return "@every 1m"
	case "log_rotation":
		return cfg.LogRotationCron
	case "ssl_renewal":
		return cfg.SSLRenewalCron
	case "healthcheck_self":
		return cfg.HealthcheckCron
	case "health_probe":
		return "@every 30s"
	case "database_check":
		return "@every 1m"
	case "tor_health":
		return cfg.TorHealthCron
	case "i2p_health":
		return cfg.I2PHealthCron
	case "cluster_heartbeat":
		return cfg.ClusterHeartbeatCron
	case "cluster_prune":
		return "@every 1m"
	case "saml_cert_rotation":
		return "30 3 * * *"
	case "federation_sync":
		return "*/5 * * * *"
	case "billing_provider_health":
		return "*/5 * * * *"
	case "billing_reconciliation":
		return "0 2 * * *"
	case "billing_renewals", "billing_manual_renewal_notices", "billing_subscription_notices":
		return "0 0 * * *"
	case "billing_usage_hourly":
		return "0 * * * *"
	case "billing_usage_periods":
		return "0 1 * * *"
	case "custom_domain_ssl_renewal":
		return cfg.CustomDomainSSLRenewalCron
	default:
		return ""
	}
}

// SetFederationSync registers the optional federation sync operation before Start.
func (s *Scheduler) SetFederationSync(syncFn func(context.Context) error) {
	s.federationSync = syncFn
}

func (s *Scheduler) syncFederation(ctx context.Context) error {
	if s.federationSync == nil {
		return nil
	}
	return s.federationSync(ctx)
}

// SetBillingTask registers an optional internal billing maintenance handler before Start.
func (s *Scheduler) SetBillingTask(taskFn func(context.Context, string) error) {
	s.billingTask = taskFn
}

// SetPrivacyRequestCleanup wires the daily export and data-request retention task.
func (s *Scheduler) SetPrivacyRequestCleanup(taskFn func(context.Context) error) {
	s.privacyRequestCleanup = taskFn
}

// SetOrganizationPurge wires the retention cleanup for soft-deleted organizations.
func (s *Scheduler) SetOrganizationPurge(taskFn func(context.Context) error) {
	s.organizationPurge = taskFn
}

// SetPrivacyRequestWorker wires the global export and account-deletion worker.
func (s *Scheduler) SetPrivacyRequestWorker(taskFn func(context.Context) error) {
	s.privacyRequestWorker = taskFn
}

// SetSAMLRotation wires the cluster-global daily SAML key rotation task before Start.
func (s *Scheduler) SetSAMLRotation(taskFn func(context.Context) error) {
	s.samlRotation = taskFn
}

func (s *Scheduler) runSAMLRotation(ctx context.Context) error {
	if s.samlRotation == nil {
		return nil
	}
	return s.samlRotation(ctx)
}

func (s *Scheduler) runBillingTask(ctx context.Context, taskName string) error {
	if s.billingTask == nil {
		return nil
	}
	return s.billingTask(ctx, taskName)
}

// Start loads/persists task state, runs the startup catch-up pass, and
// starts the scheduler loop. Per AI.md PART 19 "Startup Behavior".
func (s *Scheduler) Start() {
	s.addTasks()
	now := time.Now()
	for _, t := range s.tasks {
		s.loadOrInitTaskState(t, now)
	}

	s.wg.Add(1)
	go s.loop()
	s.logf("[scheduler] started (node=%s, %d tasks, timezone=%s, catch_up_window=%s)",
		s.nodeID, len(s.tasks), s.loc, s.catchUpWindow)
}

// Stop stops the scheduler gracefully: no new task executions are started,
// running tasks get up to 30s to finish, then locks are force-released.
// Per AI.md PART 19 "Shutdown Behavior".
func (s *Scheduler) Stop() {
	close(s.stopCh)

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(s.stopWait):
		s.logln("[scheduler] stop: timed out waiting for running tasks, force-releasing locks")
		s.forcedStop.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if _, err := s.store.ServerDB.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status = 'interrupted', last_error = 'interrupted by scheduler shutdown' WHERE last_status = 'running'`); err != nil {
			s.logf("[scheduler] stop: mark running tasks interrupted: %v", err)
		}
		if _, err := s.store.ServerDB.ExecContext(ctx, `UPDATE scheduler_tasks SET locked_by = NULL, locked_at = NULL WHERE locked_by = ?`, s.nodeID); err != nil {
			s.logf("[scheduler] stop: force-release task locks: %v", err)
		}
		cancel()
	}
	s.taskCancel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _ = s.store.ServerDB.ExecContext(ctx, `UPDATE scheduler_tasks SET locked_by = NULL, locked_at = NULL WHERE locked_by = ?`, s.nodeID)
	s.logln("[scheduler] stopped")
}

// loop is the ticker-based execution loop — Go's time/ticker per AI.md
// PART 19 "Implementation Requirements" #1, no external cron library.
func (s *Scheduler) loop() {
	defer s.wg.Done()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.tick()
		}
	}
}

func (s *Scheduler) tick() {
	now := time.Now()
	for _, t := range s.tasks {
		// enabled is read under t.mu because the admin panel can toggle it
		// concurrently via SetTaskEnabled — an unlocked read would be a data race.
		t.mu.Lock()
		ready := t.enabled && !t.running && !now.Before(t.nextRun)
		if ready {
			t.running = true
		}
		t.mu.Unlock()
		if !ready {
			continue
		}

		if s.metrics != nil {
			s.metrics.SchedulerTasksRunning.WithLabelValues(t.id).Set(1)
		}

		s.wg.Add(1)
		go func(t *task) {
			defer s.wg.Done()
			s.runTask(t)
		}(t)
	}
}

// loadOrInitTaskState upserts a task's row in scheduler_tasks, computing
// next_run for a brand-new row or performing the "Startup Behavior" catch-up
// check for an existing one: a next_run in the past but within
// catch_up_window is queued for immediate execution; further in the past, it
// is skipped and rescheduled from now.
func (s *Scheduler) loadOrInitTaskState(t *task, now time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var nextRunUnix, runCount, failCount, storedEnabled int64
	var lastStatus, lastErrorS, storedSchedule string
	row := s.store.ServerDB.QueryRowContext(ctx,
		`SELECT next_run, run_count, fail_count, enabled, COALESCE(last_status,''), COALESCE(last_error,''), schedule FROM scheduler_tasks WHERE id = ?`, t.id)
	err := row.Scan(&nextRunUnix, &runCount, &failCount, &storedEnabled, &lastStatus, &lastErrorS, &storedSchedule)

	if err != nil {
		// New task: insert with next_run computed from now, enabled seeded
		// from config (first run only).
		next := t.cron.Next(now, s.loc)
		if t.id == "cve_update" && t.enabled && s.securityData != nil && s.securityData.NeedsInitialNVDDownload() {
			next = now
		}
		t.nextRun = next
		_, insErr := s.store.ServerDB.ExecContext(ctx,
			`INSERT INTO scheduler_tasks (id, name, task_type, enabled, schedule, next_run, run_count, fail_count)
			 VALUES (?, ?, ?, ?, ?, ?, 0, 0)
			 ON CONFLICT(id) DO UPDATE SET name=excluded.name, task_type=excluded.task_type, schedule=excluded.schedule`,
			t.id, t.name, t.taskType, boolToInt(t.enabled), t.schedule, next.Unix())
		if insErr != nil {
			s.logf("[scheduler] loadOrInitTaskState: init %s: %v", t.id, insErr)
		}
		return
	}
	if t.id == "cluster_prune" {
		fixedCron, parseErr := parseCronSchedule("@every 1m")
		if parseErr != nil {
			s.logf("[scheduler] loadOrInitTaskState: invalid fixed cluster_prune schedule: %v", parseErr)
			return
		}
		t.schedule = "@every 1m"
		t.cron = fixedCron
		next := t.cron.Next(now, s.loc)
		t.nextRun = next
		_, updErr := s.store.ServerDB.ExecContext(ctx,
			`UPDATE scheduler_tasks SET name=?, task_type=?, enabled=1, schedule=?, next_run=?, locked_by=NULL, locked_at=NULL WHERE id=?`,
			t.name, t.taskType, t.schedule, next.Unix(), t.id)
		if updErr != nil {
			s.logf("[scheduler] loadOrInitTaskState: sync %s: %v", t.id, updErr)
		}
		t.enabled = true
		return
	}
	if parsed, parseErr := parseCronSchedule(storedSchedule); parseErr == nil {
		t.schedule = storedSchedule
		t.cron = parsed
	}

	// Existing row: server.db is authoritative for the enabled bit so admin
	// panel toggles (SetTaskEnabled) survive a restart per AI.md PART 19
	// ("Persistent State" — enabled is a persisted column). Non-skippable
	// tasks are always forced on regardless of the stored value. Name, type,
	// and schedule are still synced from config, and any stale lock this node
	// held across a restart is cleared.
	t.enabled = storedEnabled != 0
	if nonSkippableTasks[t.id] {
		t.enabled = true
	}
	_, updErr := s.store.ServerDB.ExecContext(ctx,
		`UPDATE scheduler_tasks SET name=?, task_type=?, enabled=?, locked_by=NULL, locked_at=NULL WHERE id=?`,
		t.name, t.taskType, boolToInt(t.enabled), t.id)
	if updErr != nil {
		s.logf("[scheduler] loadOrInitTaskState: sync %s: %v", t.id, updErr)
	}
	if t.id == "cve_update" && t.enabled && s.securityData != nil && s.securityData.NeedsInitialNVDDownload() {
		t.nextRun = now
		if _, err := s.store.ServerDB.ExecContext(ctx, `UPDATE scheduler_tasks SET next_run=? WHERE id=?`, now.Unix(), t.id); err != nil {
			s.logf("[scheduler] loadOrInitTaskState: queue initial cve_update: %v", err)
		}
		return
	}

	stored := time.Unix(nextRunUnix, 0)
	overdue := now.Sub(stored)
	switch {
	case overdue <= 0:
		// Not due yet.
		t.nextRun = stored
	case overdue <= s.catchUpWindow:
		// Missed but within the catch-up window — run immediately.
		s.logf("[scheduler] %s: missed run at %s is within catch_up_window, queuing immediate execution", t.id, stored.Format(time.RFC3339))
		t.nextRun = now
	default:
		// Missed well outside the window — skip it, resume normal schedule.
		s.logf("[scheduler] %s: missed run at %s is outside catch_up_window (%s), skipping and rescheduling", t.id, stored.Format(time.RFC3339), s.catchUpWindow)
		t.nextRun = t.cron.Next(now, s.loc)
		_, _ = s.store.ServerDB.ExecContext(ctx, `UPDATE scheduler_tasks SET next_run=? WHERE id=?`, t.nextRun.Unix(), t.id)
	}
}

// runTask executes one task run: acquires the cluster lock for global tasks,
// runs fn, records scheduler_history + scheduler_tasks state, applies
// exponential retry/backoff on failure, and audit-logs the outcome. Per
// AI.md PART 19 "Task Execution Flow" / "Task Locking (Cluster Mode)".
func (s *Scheduler) runTask(t *task) {
	defer func() {
		t.mu.Lock()
		t.running = false
		t.mu.Unlock()
		if s.metrics != nil {
			s.metrics.SchedulerTasksRunning.WithLabelValues(t.id).Set(0)
		}
	}()

	if t.taskType == "global" {
		if s.clusterService != nil {
			primary, err := s.clusterService.IsPrimary(context.Background(), s.nodeID)
			if err != nil {
				s.logf("[scheduler] %s: primary election failed: %v", t.id, err)
				return
			}
			if !primary {
				s.logf("[scheduler] %s: this node is not cluster primary, skipping this run", t.id)
				t.mu.Lock()
				t.nextRun = t.cron.Next(time.Now(), s.loc)
				t.mu.Unlock()
				return
			}
		}
		if !s.acquireLock(t) {
			s.logf("[scheduler] %s: lock held by another node, skipping this run", t.id)
			t.mu.Lock()
			t.nextRun = t.cron.Next(time.Now(), s.loc)
			t.mu.Unlock()
			return
		}
		defer s.releaseLock(t)
	}

	started := time.Now()
	_, startErr := s.store.ServerDB.Exec(`UPDATE scheduler_tasks SET last_status = 'running', last_error = NULL WHERE id = ?`, t.id)
	if startErr != nil {
		s.logf("[scheduler] %s: mark running: %v", t.id, startErr)
	}
	ctx := s.taskCtx
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := t.timeout
	if timeout <= 0 {
		timeout = time.Hour
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	err := t.fn(runCtx)
	finished := time.Now()
	duration := finished.Sub(started)

	status := "success"
	errMsg := ""
	if err != nil {
		status = "failed"
		errMsg = err.Error()
	}

	t.mu.Lock()
	if err != nil {
		t.attempt++
		if t.maxRetries > 0 && t.attempt <= t.maxRetries && (t.id != "cve_update" || securitydata.Retryable(err)) {
			backoff := t.retryDelay
			for i := 1; i < t.attempt; i++ {
				backoff *= 2
			}
			if t.maxRetryDelay > 0 && backoff > t.maxRetryDelay {
				backoff = t.maxRetryDelay
			}
			t.nextRun = finished.Add(backoff)
			status = "failed"
			s.logf("[scheduler] %s: run failed (attempt %d/%d), retrying in %s: %v", t.id, t.attempt, t.maxRetries, backoff, err)
		} else {
			t.nextRun = t.cron.Next(finished, s.loc)
			s.logf("[scheduler] %s: run failed, giving up after %d attempt(s), next run %s: %v", t.id, t.attempt, t.nextRun.Format(time.RFC3339), err)
		}
	} else {
		t.attempt = 0
		t.nextRun = t.cron.Next(finished, s.loc)
	}
	nextRun := t.nextRun
	t.mu.Unlock()

	if s.forcedStop.Load() {
		return
	}
	s.recordRun(t, started, finished, status, errMsg, nextRun)
	if err != nil && s.webhooks != nil {
		if webhookErr := s.webhooks.Dispatch(context.Background(), "admin", notify.WebhookEvent{
			Event: "scheduler.task_failed", Subject: "Scheduled task failed: " + t.name,
			Body:     "A scheduled task failed. Task ID: " + t.id + ". The detailed error remains in the server logs.",
			Severity: "critical", Timestamp: finished,
		}); webhookErr != nil {
			s.logf("[scheduler] %s: failed to queue admin webhook notification", t.id)
		}
	}

	if s.metrics != nil {
		s.metrics.SchedulerTasksTotal.WithLabelValues(t.id, status).Inc()
		s.metrics.SchedulerTaskDurationSeconds.WithLabelValues(t.id).Observe(duration.Seconds())
		s.metrics.SchedulerLastRunTimestamp.WithLabelValues(t.id).Set(float64(finished.Unix()))
	}

	if s.auditSvc != nil {
		details := fmt.Sprintf("status=%s duration=%s", status, duration.Round(time.Millisecond))
		if errMsg != "" {
			details += " error=" + errMsg
		}
		auditCtx := service.WithAuditSource(context.Background(), "scheduler")
		if aerr := s.auditSvc.RecordEvent(auditCtx, nil, "system", "scheduler_task_run", "scheduler:"+t.id, details, "", ""); aerr != nil {
			s.logf("[scheduler] %s: failed to audit-log run: %v", t.id, aerr)
		}
	}
}

// acquireLock attempts to claim the distributed lock for a global task.
// The lease is twice the task timeout with a 10-minute minimum, per AI.md
// PART 5 scheduler task configuration. With no cluster peers this succeeds.
func (s *Scheduler) acquireLock(t *task) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	lease := 2 * t.timeout
	if lease < 10*time.Minute {
		lease = 10 * time.Minute
	}
	staleBefore := time.Now().Add(-lease).Unix()
	res, err := s.store.ServerDB.ExecContext(ctx,
		`UPDATE scheduler_tasks SET locked_by=?, locked_at=? WHERE id=? AND (locked_by IS NULL OR locked_by='' OR locked_at < ?)`,
		s.nodeID, time.Now().Unix(), t.id, staleBefore)
	if err != nil {
		s.logf("[scheduler] %s: acquireLock: %v", t.id, err)
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

func (s *Scheduler) releaseLock(t *task) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.store.ServerDB.ExecContext(ctx,
		`UPDATE scheduler_tasks SET locked_by=NULL, locked_at=NULL WHERE id=? AND locked_by=?`, t.id, s.nodeID)
	if err != nil {
		s.logf("[scheduler] %s: releaseLock: %v", t.id, err)
	}
}

func (s *Scheduler) recordRun(t *task, started, finished time.Time, status, errMsg string, nextRun time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	durationMs := finished.Sub(started).Milliseconds()
	_, err := s.store.ServerDB.ExecContext(ctx,
		`INSERT INTO scheduler_history (task_id, started_at, finished_at, status, error, duration_ms) VALUES (?, ?, ?, ?, ?, ?)`,
		t.id, started.Unix(), finished.Unix(), status, nullIfEmpty(errMsg), durationMs)
	if err != nil {
		s.logf("[scheduler] %s: recordRun: insert history: %v", t.id, err)
	}

	var errArg interface{}
	if errMsg != "" {
		errArg = errMsg
	}
	runInc, failInc := 0, 0
	if status == "success" {
		runInc = 1
	} else {
		failInc = 1
	}
	_, err = s.store.ServerDB.ExecContext(ctx,
		`UPDATE scheduler_tasks SET last_run=?, last_status=?, last_error=?, next_run=?, run_count=run_count+?, fail_count=fail_count+? WHERE id=?`,
		finished.Unix(), status, errArg, nextRun.Unix(), runInc, failInc, t.id)
	if err != nil {
		s.logf("[scheduler] %s: recordRun: update state: %v", t.id, err)
	}
}

func nullIfEmpty(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// cleanupTokens removes expired API tokens from users.db.
func (s *Scheduler) cleanupTokens(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	res, err := s.store.UsersDB.ExecContext(ctx,
		`DELETE FROM api_tokens WHERE expires_at IS NOT NULL AND expires_at < ?`,
		time.Now().UTC(),
	)
	if err != nil {
		return fmt.Errorf("cleanupTokens: %w", err)
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		s.logf("[scheduler] cleanupTokens: removed %d expired tokens", n)
	}

	// Invites use INTEGER unix-second expiries (see password_resets convention),
	// so they are compared against time.Now().Unix(), not a DATETIME.
	invRes, err := s.store.UsersDB.ExecContext(ctx,
		`DELETE FROM invites WHERE expires_at < ?`,
		time.Now().Unix(),
	)
	if err != nil {
		return fmt.Errorf("cleanupTokens (invites): %w", err)
	}
	if in, _ := invRes.RowsAffected(); in > 0 {
		s.logf("[scheduler] cleanupTokens: removed %d expired invites", in)
	}
	captchaCount, err := s.store.CleanupCaptchaChallenges(ctx, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("cleanupTokens (captchas): %w", err)
	}
	if captchaCount > 0 {
		s.logf("[scheduler] cleanupTokens: removed %d expired captcha challenges", captchaCount)
	}
	return nil
}

// cleanupSecurityReports applies the PART 11 retention period to closed reports.
func (s *Scheduler) cleanupSecurityReports(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	removed, err := s.store.CleanupSecurityReports(ctx, s.securityRetentionDays)
	if err != nil {
		return fmt.Errorf("cleanupSecurityReports: %w", err)
	}
	if removed > 0 {
		s.logf("[scheduler] security_cleanup: removed %d expired closed reports", removed)
	}
	orgRemoved, err := service.NewOrgAuditService(s.store).Cleanup(ctx)
	if err != nil {
		return fmt.Errorf("cleanupSecurityReports (organization audit): %w", err)
	}
	if orgRemoved > 0 {
		s.logf("[scheduler] security_cleanup: removed %d expired organization audit entries", orgRemoved)
	}
	ipBlocksRemoved, err := service.NewAuthService(s.store).CleanupIPBlockHistory(ctx, time.Now().UTC(), s.ipBlockHistoryRetentionDays)
	if err != nil {
		return fmt.Errorf("cleanupSecurityReports (IP block history): %w", err)
	}
	if ipBlocksRemoved > 0 {
		s.logf("[scheduler] security_cleanup: removed %d expired IP block history entries", ipBlocksRemoved)
	}
	if s.configDir != "" {
		oldKeyPath := filepath.Join(s.configDir, "security", "pgp.priv.old.asc.enc")
		info, statErr := os.Stat(oldKeyPath)
		if statErr != nil && !os.IsNotExist(statErr) {
			return fmt.Errorf("security_cleanup stat retired key: %w", statErr)
		}
		if statErr == nil && time.Since(info.ModTime()) >= 30*24*time.Hour {
			if err := os.Remove(oldKeyPath); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("security_cleanup remove retired key: %w", err)
			}
		}
	}
	if _, err := s.store.CleanupExpiredPreviousAppSecrets(ctx, time.Now().UTC()); err != nil {
		return fmt.Errorf("security_cleanup retire previous application secrets: %w", err)
	}
	premigrationRemoved, err := s.store.CleanupPremigrationSnapshots(ctx, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("security_cleanup remove expired pre-migration snapshots: %w", err)
	}
	if premigrationRemoved > 0 {
		s.logf("[scheduler] security_cleanup: removed %d expired pre-migration snapshots", premigrationRemoved)
	}
	return nil
}

func (s *Scheduler) cleanupExpiredIPBlocks(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	released, err := service.NewAuthService(s.store).ReleaseExpiredIPBlocks(ctx, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("cleanup expired IP blocks: %w", err)
	}
	if released > 0 {
		s.logf("[scheduler] ip_block_cleanup: released %d expired blocks", released)
	}
	return nil
}

// checkDatabase probes every read and write database handle.
func (s *Scheduler) checkDatabase(ctx context.Context) error {
	if s.store == nil {
		return errors.New("database check: store is unavailable")
	}
	checkCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return s.store.CheckDatabase(checkCtx)
}

// selfHealthCheck pings both databases.
func (s *Scheduler) selfHealthCheck(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var firstErr error
	if s.store.ServerDB != nil {
		if err := s.store.ServerDB.PingContext(ctx); err != nil {
			firstErr = fmt.Errorf("server.db ping failed: %w", err)
		}
	}
	if s.store.UsersDB != nil {
		if err := s.store.UsersDB.PingContext(ctx); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("users.db ping failed: %w", err)
		}
	}
	return firstErr
}

// expireURLs deactivates or deletes URLs whose expires_at has passed.
func (s *Scheduler) expireURLs(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	res, err := s.store.UsersDB.ExecContext(ctx,
		`DELETE FROM urls WHERE expires_at IS NOT NULL AND expires_at < ?`,
		time.Now().UTC(),
	)
	if err != nil {
		return fmt.Errorf("expireURLs: %w", err)
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		s.logf("[scheduler] expireURLs: removed %d expired URLs", n)
	}
	return nil
}

// rotateLogs rotates ordinary logs and delegates audit.log to its
// hash-chain-aware logger.
func (s *Scheduler) rotateLogs(ctx context.Context) error {
	if s.logDir == "" {
		s.logln("[scheduler] log_rotation: no log directory configured, skipping")
		return nil
	}

	auditLogFile := s.auditLogFile
	if auditLogFile == "" {
		auditLogFile = "audit.log"
	}

	now := time.Now()
	policies := s.rotationPolicies()
	rotated := 0
	removed := 0
	if s.auditLogRotate != nil {
		if err := s.auditLogRotate(); err != nil {
			s.logf("[scheduler] log_rotation: %s: %v", auditLogFile, err)
		}
	}

	for _, policy := range policies {
		if policy.Kind == "audit" || policy.File == "" || strings.EqualFold(strings.TrimSpace(policy.Rotate), "never") {
			continue
		}
		path := filepath.Join(s.logDir, policy.File)
		fi, err := os.Stat(path)
		if err != nil {
			continue // file doesn't exist — skip
		}
		if fi.Size() == 0 {
			continue // nothing to rotate
		}
		if !logRotationDue(policy.Rotate, fi, now) {
			continue
		}

		archivePath := nextLogArchivePath(s.logDir, policy.File, now, policy.Compress)

		var rotateErr error
		if policy.Compress {
			rotateErr = compressLog(path, archivePath)
		} else {
			rotateErr = archiveLog(path, archivePath)
		}
		if rotateErr != nil {
			s.logf("[scheduler] log_rotation: archive %s: %v", policy.File, rotateErr)
			continue
		}
		rotated++
	}

	for _, policy := range policies {
		if policy.Kind == "audit" || policy.File == "" {
			continue
		}
		count, err := pruneLogArchives(s.logDir, policy, now)
		if err != nil {
			s.logf("[scheduler] log_rotation: prune %s: %v", policy.File, err)
			continue
		}
		removed += count
	}

	if rotated > 0 || removed > 0 {
		s.logf("[scheduler] log_rotation: rotated %d file(s), removed %d old archive(s)", rotated, removed)
	}
	return nil
}

func logRotationDue(policy string, info os.FileInfo, now time.Time) bool {
	value := strings.ToLower(strings.TrimSpace(policy))
	if value == "" || value == "never" {
		return false
	}
	parts := strings.Split(value, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if bytes, ok := parseLogRotationSize(part); ok && info.Size() >= bytes {
			return true
		}
		if logRotationTimeDue(part, info.ModTime(), now) {
			return true
		}
	}
	return false
}

func parseLogRotationSize(value string) (int64, bool) {
	unit := int64(0)
	switch {
	case strings.HasSuffix(value, "mb"):
		unit = 1024 * 1024
		value = strings.TrimSuffix(value, "mb")
	case strings.HasSuffix(value, "gb"):
		unit = 1024 * 1024 * 1024
		value = strings.TrimSuffix(value, "gb")
	default:
		return 0, false
	}
	amount, err := strconv.ParseInt(value, 10, 64)
	if err != nil || amount < 1 || amount > int64(^uint64(0)>>1)/unit {
		return 0, false
	}
	return amount * unit, true
}

func logRotationTimeDue(policy string, modified, now time.Time) bool {
	modified = modified.UTC()
	now = now.UTC()
	switch policy {
	case "daily":
		return modified.Before(time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC))
	case "weekly":
		start := now.AddDate(0, 0, -((int(now.Weekday()) + 6) % 7))
		start = time.Date(start.Year(), start.Month(), start.Day(), 0, 0, 0, 0, time.UTC)
		return modified.Before(start)
	case "monthly":
		return modified.Before(time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC))
	case "yearly":
		return modified.Before(time.Date(now.Year(), time.January, 1, 0, 0, 0, 0, time.UTC))
	default:
		return false
	}
}

func nextLogArchivePath(dir, name string, now time.Time, compress bool) string {
	base := fmt.Sprintf("%s.%s", name, now.UTC().Format("2006-01-02"))
	compressionSuffix := ""
	if compress {
		compressionSuffix = ".gz"
	}
	path := filepath.Join(dir, base+compressionSuffix)
	for index := 1; ; index++ {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return path
		} else if err != nil {
			return path
		}
		path = filepath.Join(dir, fmt.Sprintf("%s.%d%s", base, index, compressionSuffix))
	}
}

func pruneLogArchives(dir string, policy config.LogRotationPolicy, now time.Time) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	type archive struct {
		path string
		info os.FileInfo
	}
	archives := make([]archive, 0)
	prefix := policy.File + "."
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		archives = append(archives, archive{filepath.Join(dir, entry.Name()), info})
	}
	sort.Slice(archives, func(i, j int) bool { return archives[i].info.ModTime().After(archives[j].info.ModTime()) })
	keep := strings.ToLower(strings.TrimSpace(policy.Keep))
	remove := make([]bool, len(archives))
	switch {
	case keep == "forever":
		return 0, nil
	case keep == "none" || keep == "":
		for i := range remove {
			remove[i] = true
		}
	case strings.HasSuffix(keep, "d") || strings.HasSuffix(keep, "w") || strings.HasSuffix(keep, "m"):
		unit := keep[len(keep)-1]
		amount, parseErr := strconv.Atoi(strings.TrimSuffix(keep, string(unit)))
		if parseErr != nil || amount < 1 {
			for i := range remove {
				remove[i] = true
			}
		} else {
			cutoff := now
			switch unit {
			case 'd':
				cutoff = now.AddDate(0, 0, -amount)
			case 'w':
				cutoff = now.AddDate(0, 0, -7*amount)
			case 'm':
				cutoff = now.AddDate(0, -amount, 0)
			}
			for i := range archives {
				remove[i] = archives[i].info.ModTime().Before(cutoff)
			}
		}
	default:
		count, parseErr := strconv.Atoi(keep)
		if parseErr != nil || count < 1 {
			for i := range remove {
				remove[i] = true
			}
		} else {
			for i := count; i < len(remove); i++ {
				remove[i] = true
			}
		}
	}
	removed := 0
	for i, shouldRemove := range remove {
		if shouldRemove {
			if err := os.Remove(archives[i].path); err != nil && !os.IsNotExist(err) {
				return removed, err
			}
			removed++
		}
	}
	return removed, nil
}

// archiveLog copies a rotated log into a new archive and truncates the active
// file only after the archive has been written successfully.
func archiveLog(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open source: %w", err)
	}
	defer func() { _ = in.Close() }()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".logrotate-*")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()
	if _, err := io.Copy(tmp, in); err != nil {
		return fmt.Errorf("copy: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync archive: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close archive: %w", err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("rename archive: %w", err)
	}
	return os.Truncate(src, 0)
}

// compressLog reads src, writes a gzip-compressed copy to dst, then truncates
// src so the logger process can keep writing to the same file descriptor.
// The compressed archive is written atomically via a temp file.
func compressLog(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open source: %w", err)
	}
	defer func() { _ = in.Close() }()

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".logrotate-*")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName) // no-op if rename succeeded
	}()

	gz := gzip.NewWriter(tmp)
	if _, err := io.Copy(gz, in); err != nil {
		return fmt.Errorf("compress: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("gzip close: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("temp close: %w", err)
	}

	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("rename: %w", err)
	}

	return os.Truncate(src, 0)
}

// cleanupSessions removes expired sessions from both session tables.
// admin_sessions lives in server.db; user_sessions lives in users.db.
func (s *Scheduler) cleanupSessions(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	now := time.Now().Unix()
	var total int64
	var firstErr error

	resAdmin, err := s.store.ServerDB.ExecContext(ctx,
		`DELETE FROM admin_sessions WHERE expires_at < ?`, now)
	if err != nil {
		firstErr = fmt.Errorf("admin_sessions: %w", err)
	} else {
		n, _ := resAdmin.RowsAffected()
		total += n
	}

	resUser, err := s.store.UsersDB.ExecContext(ctx,
		`DELETE FROM user_sessions WHERE expires_at < ?`, now)
	if err != nil && firstErr == nil {
		firstErr = fmt.Errorf("user_sessions: %w", err)
	} else if err == nil {
		n, _ := resUser.RowsAffected()
		total += n
	}

	if total > 0 {
		s.logf("[scheduler] cleanupSessions: removed %d expired sessions", total)
	}
	return firstErr
}

// renewSSL checks and renews Let's Encrypt certificates expiring within 7 days.
// Silently skips when no certificates are configured.
func (s *Scheduler) renewSSL(ctx context.Context) error {
	s.sslRenewalMu.RLock()
	renewer := s.sslRenewer
	s.sslRenewalMu.RUnlock()
	if renewer == nil {
		return nil
	}
	return renewer(ctx)
}

func (s *Scheduler) SetSSLRenewer(renew func(context.Context) error) {
	s.sslRenewalMu.Lock()
	s.sslRenewer = renew
	s.sslRenewalMu.Unlock()
}

// verifyDomains runs the custom-domain maintenance sweep (AI.md PART 36): it
// re-checks pending/failed DNS-TXT ownership verifications that are still
// inside the verification_ttl window, then deletes any that remained
// unverified past that window. It is a no-op when the custom-domain service is
// not wired (custom_domains disabled). Runs as a global task so only one
// cluster node mutates the shared domain table per tick.
func (s *Scheduler) verifyDomains(ctx context.Context) error {
	if s.domainSvc == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	retried, err := s.domainSvc.RetryPendingVerifications(ctx)
	if err != nil {
		return fmt.Errorf("domain_verification: retry sweep: %w", err)
	}

	removed, err := s.domainSvc.CleanupExpiredPendingVerifications(ctx)
	if err != nil {
		return fmt.Errorf("domain_verification: cleanup sweep: %w", err)
	}

	if retried > 0 || removed > 0 {
		s.logf("[scheduler] domain_verification: re-checked %d pending domain(s), removed %d expired", retried, removed)
	}
	return nil
}

func (s *Scheduler) renewCustomDomainSSL(ctx context.Context) error {
	if s.domainSvc == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	return s.domainSvc.RenewExpiringDNSCertificates(ctx)
}

// updateGeoIP downloads the configured GeoIP databases via the geoip
// service. Skips silently when the service is not wired (e.g. GeoIP
// disabled in config).
func (s *Scheduler) updateGeoIP(ctx context.Context) error {
	if s.geoip == nil || !s.geoip.Enabled() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	if err := s.geoip.Update(ctx); err != nil {
		return fmt.Errorf("geoip_update: %w", err)
	}
	return nil
}

// runDailyBackup creates a dated full backup + the fixed-name daily incremental
// per AI.md PART 22. Both files are verified after creation. Also used for
// backup_hourly (same underlying routine — see AI.md PART 19's backup task
// table; both create/verify then apply retention). Silently skips when
// backupDir is not configured. When compliance mode is enabled, the backup
// password is read from secrets.yml; if compliance requires encryption and
// no password is available, the run is skipped with a logged warning.
func (s *Scheduler) runDailyBackup(ctx context.Context) error {
	if s.backupDir == "" {
		return nil
	}
	beforeBackup, snapshotErr := snapshotBackupArchives(s.backupDir)
	if snapshotErr != nil {
		return fmt.Errorf("backup_daily: inspect existing backups: %w", snapshotErr)
	}
	password := ""
	if s.configDir != "" {
		stored, found, err := config.GetSecretValue(s.configDir, "backup.encryption.password")
		if err != nil {
			s.recordBackupAudit(ctx, "backup.failed", "backup", "reason=read_encryption_password")
			return fmt.Errorf("backup_daily: read encryption password: %w", err)
		}
		if found {
			password, err = config.DecryptSecretValue(s.backupEncryptionKey, stored)
			if err != nil {
				s.recordBackupAudit(ctx, "backup.failed", "backup", "reason=decrypt_encryption_password")
				return fmt.Errorf("backup_daily: decrypt encryption password: %w", err)
			}
		}
	}
	if s.complianceRequired && password == "" {
		s.logf("[scheduler] backup: skipped — compliance mode requires an encrypted backup and no backup password is configured")
		s.recordBackupAudit(ctx, "backup.failed", "backup", "reason=compliance_password_missing")
		return nil
	}
	secrets, err := s.backupAppSecrets(ctx)
	if err != nil {
		s.recordBackupFailure(ctx, err)
		return fmt.Errorf("backup_daily: read application secrets: %w", err)
	}
	opts := backup.Options{
		Password:           password,
		ComplianceRequired: s.complianceRequired,
		CreatedBy:          "scheduler",
		DiskThreshold:      s.backupDiskThreshold,
		AppSecrets:         secrets,
	}
	if err := backup.RunDailyBackup(s.configDir, s.dataDir, s.backupDir, opts); err != nil {
		// A disk-full skip is an expected, non-error condition (AI.md PART 22):
		// log backup.skipped_disk_full and leave existing backups untouched
		// rather than failing the task.
		if errors.Is(err, backup.ErrSkippedDiskFull) {
			s.logf("[scheduler] backup.skipped_disk_full: %v", err)
			s.recordBackupAudit(ctx, "backup.skipped_disk_full", "backup", err.Error())
			return nil
		}
		s.recordBackupFailure(ctx, err)
		return fmt.Errorf("backup_daily: %w", err)
	}
	s.logf("[scheduler] backup: complete (full + daily incremental written and verified)")
	s.auditBackupChanges(ctx, beforeBackup, password)

	retention := backup.Retention{
		MaxBackups:   s.retention.MaxBackups,
		KeepWeekly:   s.retention.KeepWeekly,
		KeepMonthly:  s.retention.KeepMonthly,
		KeepYearly:   s.retention.KeepYearly,
		MaxTotalSize: s.retention.MaxTotalSize,
	}
	beforeRetention, _ := snapshotBackupArchives(s.backupDir)
	if err := backup.ApplyRetention(s.backupDir, retention); err != nil {
		s.logf("[scheduler] backup: retention sweep failed: %v", err)
		s.recordBackupAudit(ctx, "backup.failed", "backup", "reason=retention_cleanup_failed")
	} else {
		s.auditBackupRetention(ctx, beforeRetention)
	}
	return nil
}

func (s *Scheduler) runHourlyBackup(ctx context.Context) error {
	if s.backupDir == "" {
		return nil
	}
	password, err := s.backupPassword()
	if err != nil {
		s.recordBackupAudit(ctx, "backup.failed", "backup", "reason=read_encryption_password")
		return err
	}
	beforeBackup, err := snapshotBackupArchives(s.backupDir)
	if err != nil {
		return fmt.Errorf("backup_hourly: inspect existing backups: %w", err)
	}
	if s.complianceRequired && password == "" {
		s.logf("[scheduler] backup_hourly: skipped — compliance mode requires an encrypted backup and no backup password is configured")
		s.recordBackupAudit(ctx, "backup.failed", "backup", "reason=compliance_password_missing")
		return nil
	}
	secrets, err := s.backupAppSecrets(ctx)
	if err != nil {
		s.recordBackupFailure(ctx, err)
		return fmt.Errorf("backup_hourly: read application secrets: %w", err)
	}
	opts := backup.Options{Password: password, ComplianceRequired: s.complianceRequired, CreatedBy: "scheduler", DiskThreshold: s.backupDiskThreshold, AppSecrets: secrets}
	if err := backup.RunHourlyBackup(s.configDir, s.dataDir, s.backupDir, opts); err != nil {
		if errors.Is(err, backup.ErrSkippedDiskFull) {
			s.logf("[scheduler] backup.skipped_disk_full: %v", err)
			s.recordBackupAudit(ctx, "backup.skipped_disk_full", "backup", err.Error())
			return nil
		}
		s.recordBackupFailure(ctx, err)
		return fmt.Errorf("backup_hourly: %w", err)
	}
	s.auditBackupChanges(ctx, beforeBackup, password)
	retention := backup.Retention{
		MaxBackups: s.retention.MaxBackups, KeepWeekly: s.retention.KeepWeekly,
		KeepMonthly: s.retention.KeepMonthly, KeepYearly: s.retention.KeepYearly,
		MaxTotalSize: s.retention.MaxTotalSize,
	}
	beforeRetention, _ := snapshotBackupArchives(s.backupDir)
	if err := backup.ApplyRetention(s.backupDir, retention); err != nil {
		s.logf("[scheduler] backup_hourly: retention sweep failed: %v", err)
		s.recordBackupAudit(ctx, "backup.failed", "backup", "reason=retention_cleanup_failed")
	} else {
		s.auditBackupRetention(ctx, beforeRetention)
	}
	s.logf("[scheduler] backup_hourly: complete (incremental written and verified)")
	return nil
}

func (s *Scheduler) backupAppSecrets(ctx context.Context) (map[string]backup.AppSecret, error) {
	rows, err := s.store.ExportAppSecrets(ctx)
	if err != nil {
		return nil, err
	}
	secrets := make(map[string]backup.AppSecret, len(rows))
	for _, row := range rows {
		secrets[row.Name] = backup.AppSecret{Value: row.Value, Version: row.Version, UpdatedAt: row.UpdatedAt}
	}
	return secrets, nil
}

type backupArchiveState struct {
	size    int64
	modTime time.Time
}

func snapshotBackupArchives(dir string) (map[string]backupArchiveState, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return map[string]backupArchiveState{}, nil
	}
	if err != nil {
		return nil, err
	}
	archives := make(map[string]backupArchiveState, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || (!strings.HasSuffix(entry.Name(), ".tar.gz") && !strings.HasSuffix(entry.Name(), ".tar.gz.enc")) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.Mode().IsRegular() {
			archives[entry.Name()] = backupArchiveState{size: info.Size(), modTime: info.ModTime()}
		}
	}
	return archives, nil
}

func (s *Scheduler) recordBackupAudit(ctx context.Context, action, resource, details string) {
	if s.auditSvc == nil {
		return
	}
	if err := s.auditSvc.RecordEvent(service.WithAuditSource(ctx, "scheduler"), nil, "system", action, resource, details, "", ""); err != nil {
		s.logf("[scheduler] failed to record backup audit event %q: %v", action, err)
	}
}

func (s *Scheduler) recordBackupFailure(ctx context.Context, err error) {
	if errors.Is(err, backup.ErrSkippedDiskFull) {
		s.recordBackupAudit(ctx, "backup.skipped_disk_full", "backup", err.Error())
		return
	}
	details := "error=" + err.Error()
	s.recordBackupAudit(ctx, "backup.failed", "backup", details)
	if strings.Contains(strings.ToLower(err.Error()), "verification failed") {
		s.recordBackupAudit(ctx, "backup.verification_failed", "backup", details)
	}
}

func (s *Scheduler) auditBackupChanges(ctx context.Context, before map[string]backupArchiveState, password string) {
	after, err := snapshotBackupArchives(s.backupDir)
	if err != nil {
		s.recordBackupAudit(ctx, "backup.failed", "backup", "reason=list_created_archives")
		return
	}
	names := make([]string, 0, len(after))
	for name, current := range after {
		previous, existed := before[name]
		if !existed || previous != current {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		manifest, err := backup.ReadManifest(filepath.Join(s.backupDir, name), password)
		if err != nil {
			s.recordBackupAudit(ctx, "backup.failed", "backup:"+name, "reason=read_verified_manifest")
			continue
		}
		if strings.HasPrefix(name, "caslink-daily.tar.gz") {
			details := fmt.Sprintf("filename=%s;files_changed=%d;files_deleted=%d;verified=true", name, len(manifest.Files), len(manifest.Deleted))
			s.recordBackupAudit(ctx, "backup.daily_updated", "backup:"+name, details)
			continue
		}
		state := after[name]
		details := fmt.Sprintf("filename=%s;size=%d;encrypted=%t;verification=passed;created_by=%s", name, state.size, manifest.Encrypted, manifest.CreatedBy)
		s.recordBackupAudit(ctx, "backup.created", "backup:"+name, details)
	}
}

func (s *Scheduler) auditBackupRetention(ctx context.Context, before map[string]backupArchiveState) {
	after, err := snapshotBackupArchives(s.backupDir)
	if err != nil {
		s.recordBackupAudit(ctx, "backup.failed", "backup", "reason=list_retained_archives")
		return
	}
	var deleted []string
	for name := range before {
		if _, exists := after[name]; !exists {
			deleted = append(deleted, name)
		}
	}
	if len(deleted) == 0 {
		return
	}
	sort.Strings(deleted)
	details := fmt.Sprintf("deleted_files=%s;reason=retention_policy;remaining_count=%d", strings.Join(deleted, ","), len(after))
	s.recordBackupAudit(ctx, "backup.retention_cleanup", "backup", details)
}

func (s *Scheduler) backupPassword() (string, error) {
	if s.configDir == "" {
		return "", nil
	}
	stored, found, err := config.GetSecretValue(s.configDir, "backup.encryption.password")
	if err != nil {
		return "", fmt.Errorf("backup: read encryption password: %w", err)
	}
	if !found {
		return "", nil
	}
	password, err := config.DecryptSecretValue(s.backupEncryptionKey, stored)
	if err != nil {
		return "", fmt.Errorf("backup: decrypt encryption password: %w", err)
	}
	return password, nil
}

// updateBlocklist downloads updated IP/domain blocklists from configured
// sources and stores them under {data_dir}/security/blocklists/.
// Silently skips when no sources are configured.
func (s *Scheduler) updateBlocklist(ctx context.Context) error {
	if s.blocklistManager != nil {
		policy := s.blocklistManager.Policy()
		if !policy.AutoUpdate {
			return nil
		}
		results := s.blocklistManager.UpdateAll(ctx, false)
		for _, result := range results {
			if result.Status == "error" {
				return fmt.Errorf("blocklist source %s update failed: %s", result.ID, result.LastError)
			}
		}
		return nil
	}
	if len(s.blocklistSources) == 0 {
		return nil
	}

	dir := filepath.Join(s.dataDir, "security", "blocklists")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("blocklist_update: mkdir %s: %w", dir, err)
	}

	var lastErr error
	for _, src := range s.blocklistSources {
		if !src.Enabled {
			continue
		}
		if err := s.downloadToFile(src.URL, filepath.Join(dir, sanitizeFilename(src.Name)+".txt")); err != nil {
			s.logf("[scheduler] blocklist_update: download %s (%s): %v", src.Name, src.URL, err)
			lastErr = err
		} else {
			s.logf("[scheduler] blocklist_update: updated %s", src.Name)
		}
	}
	return lastErr
}

func (s *Scheduler) SetBlocklistManager(manager *service.BlocklistManager) {
	s.blocklistManager = manager
}

// updateCVE downloads updated CVE/security database feeds from configured
// sources and stores them under {data_dir}/security/cve/.
// Silently skips when no sources are configured.
func (s *Scheduler) updateCVE(ctx context.Context) error {
	if s.securityData == nil {
		return nil
	}
	if err := s.securityData.Update(ctx); err != nil {
		s.logf("[scheduler] cve_update: update failed: %v", err)
		return err
	}
	s.logf("[scheduler] cve_update: security datasets updated")
	return nil
}

// checkForUpdate implements the `update_check` task (AI.md PART 19):
// notify-only unless update.auto_install is true, and honors
// update.defer_days against each release's GitHub publication time. The manual
// updater intentionally bypasses this scheduled-only age filter.
func (s *Scheduler) checkForUpdate(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()

	s.updateMu.RLock()
	branch, buildEpoch := s.cfg.UpdateBranch, s.updateBuildEpoch
	autoInstall, deferDays := s.cfg.UpdateAutoInstall, s.cfg.UpdateDeferDays
	s.updateMu.RUnlock()
	if branch == "" {
		branch = "stable"
	}
	release, err := updater.CheckForScheduledUpdateWithBuildEpoch(ctx, s.version, buildEpoch, branch, deferDays, time.Now())
	if err != nil {
		return fmt.Errorf("update_check: %w", err)
	}
	if err := persistScheduledUpdateCheck(ctx, s.store, branch, s.version, release); err != nil {
		return fmt.Errorf("update_check: persist result: %w", err)
	}
	if release == nil {
		return nil // already up to date
	}

	s.logf("[scheduler] update_check: new release available: %s (current: %s)", release.TagName, s.version)
	if s.notifications != nil {
		title := "Update available: " + release.TagName
		message := fmt.Sprintf("A newer release is available on the %s channel.", branch)
		if err := s.notifications.NotifyAdminsEvent(ctx, "update_available", "info", title, message); err != nil {
			s.logf("[scheduler] update_check: notify update available: %v", err)
		}
	}

	if !autoInstall {
		return nil
	}

	if !paths.IsSystemMode() || runtime.GOOS == "windows" {
		if s.auditSvc != nil {
			reason := "not_elevated"
			if runtime.GOOS == "windows" {
				reason = "windows_service"
			}
			details, _ := json.Marshal(map[string]string{"reason": reason, "version": release.TagName})
			if err := s.auditSvc.RecordEvent(ctx, nil, "system", "update.install_skipped", "server.update", string(details), "", ""); err != nil {
				s.logf("[scheduler] update_check: audit install-skipped event: %v", err)
			}
		}
		s.logf("[scheduler] update_check: auto-install skipped for %s because the server did not start elevated", release.TagName)
		return nil
	}
	if err := updater.StageUpdate(ctx, release, s.dataDir); err != nil {
		if s.notifications != nil {
			if notifyErr := s.notifications.NotifyAdminsEvent(ctx, "update_failed", "error", "Update failed: "+release.TagName, "The server could not stage the update. Check the server log for details."); notifyErr != nil {
				s.logf("[scheduler] update_check: notify staging failure: %v", notifyErr)
			}
		}
		return fmt.Errorf("update_check: stage %s: %w", release.TagName, err)
	}
	if s.notifications != nil {
		message := fmt.Sprintf("Release %s is staged and will be applied after a service restart.", release.TagName)
		if err := s.notifications.NotifyAdminsEvent(ctx, "update_staged", "warning", "Update staged: "+release.TagName, message); err != nil {
			s.logf("[scheduler] update_check: notify staged update: %v", err)
		}
	}
	if s.auditSvc != nil {
		details, _ := json.Marshal(map[string]string{"version": release.TagName})
		if err := s.auditSvc.RecordEvent(ctx, nil, "system", "update.staged", "server.update", string(details), "", ""); err != nil {
			s.logf("[scheduler] update_check: audit staged event: %v", err)
		}
	}
	if s.updateRestart != nil {
		s.updateRestart()
		s.logf("[scheduler] update_check: staged %s and requested a graceful service restart", release.TagName)
	} else {
		s.logf("[scheduler] update_check: staged %s; restart the service to apply it", release.TagName)
	}
	return nil
}

func persistScheduledUpdateCheck(ctx context.Context, st *store.Store, channel, current string, release *updater.Release) error {
	if st == nil {
		return errors.New("update check store is unavailable")
	}
	latest, available := current, false
	if release != nil {
		latest, available = release.TagName, true
	}
	return st.PersistUpdateCheck(ctx, channel, current, latest, available, time.Now().UTC())
}

// downloadToFile fetches url and writes the body to dest atomically (write to
// a temp file then rename). Follows up to 5 redirects; times out after 60 s.
func (s *Scheduler) downloadToFile(url, dest string) error {
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return fmt.Errorf("GET %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: unexpected status %d", url, resp.StatusCode)
	}

	tmp := dest + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}

	if _, err = io.Copy(f, resp.Body); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write to temp file: %w", err)
	}
	if err = f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp file: %w", err)
	}

	if err = os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename %s → %s: %w", tmp, dest, err)
	}
	return nil
}

// sanitizeFilename replaces characters that are unsafe in file names with
// underscores so that source names can be used as file name stems.
func sanitizeFilename(name string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	s := b.String()
	if s == "" {
		return "source"
	}
	return s
}

// checkTorHealth verifies the Tor hidden-service process is running.
// If it is not running, a restart is attempted. Silently skips when no
// Tor checker has been registered (i.e. Tor binary was not found at startup).
func (s *Scheduler) checkTorHealth(ctx context.Context) error {
	if s.torChecker == nil {
		return nil
	}

	if s.torChecker.IsRunning() {
		return nil
	}

	s.logf("[scheduler] tor_health: Tor process is not running — attempting restart")
	if err := s.torChecker.Restart(); err != nil {
		return fmt.Errorf("tor_health: restart failed: %w", err)
	}
	s.logf("[scheduler] tor_health: Tor restarted successfully")
	return nil
}

// checkI2PHealth verifies the application-owned I2P provider and restarts it when needed.
func (s *Scheduler) checkI2PHealth(ctx context.Context) error {
	if s.i2pChecker == nil || s.i2pChecker.IsRunning() {
		return nil
	}
	s.logf("[scheduler] i2p_health: I2P provider is not running — attempting restart")
	if err := s.i2pChecker.Restart(); err != nil {
		return fmt.Errorf("i2p_health: restart failed: %w", err)
	}
	s.logf("[scheduler] i2p_health: I2P provider restart requested")
	return nil
}

// clusterHeartbeat implements the 30-second shared-database cluster heartbeat.
func (s *Scheduler) clusterHeartbeat(ctx context.Context) error {
	if s.clusterService == nil {
		return nil
	}
	joined, _, err := config.GetSecretValue(s.configDir, "cluster.joined")
	if err != nil {
		return fmt.Errorf("read cluster membership state: %w", err)
	}
	if joined == "true" {
		return s.clusterService.RecordJoinedHeartbeat(ctx, s.nodeID, s.version, "", s.startedAt)
	}
	return s.clusterService.RecordHeartbeat(ctx, s.nodeID, s.version, "", s.startedAt)
}
