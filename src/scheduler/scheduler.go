package scheduler

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/caslink/src/backup"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/httpretry"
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
	RequestRestart(context.Context) error
}

type i2pHealthChecker interface {
	IsRunning() bool
	RequestRestart(context.Context) error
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

	mu                sync.Mutex // guards running/nextRun/attempt — one goroutine touches a task at a time
	running           bool
	nextRun           time.Time
	attempt           int // consecutive failure count since the last success, for backoff
	retryAttempt      int // retries within the current scheduled run
	skippedOccurrence bool
}

type diskAlertState struct {
	inAppNotified time.Time
	emailNotified time.Time
}

type databaseAlertState struct {
	failures        int
	since           time.Time
	lastNotified    time.Time
	lastDegradedLog time.Time
	notifying       bool
}

func configuredSchedule(tasks config.SchedulerTasksConfig, id, fallback string) string {
	if configured := strings.TrimSpace(tasks[id].Schedule); configured != "" {
		return configured
	}
	return fallback
}

type schedulerFailureEmailState struct {
	lastNotified int64
	failures     int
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

	logDir               string // path to log directory for log_rotation; may be ""
	auditLogFile         string
	auditLogRotate       func() error
	logRotationMu        sync.RWMutex
	logRotationPolicies  []config.LogRotationPolicy
	geoip                *geoip.Service // optional; nil → geoip_update is a no-op
	configDir            string         // for daily backup; may be ""
	dataDir              string         // for daily backup; may be ""
	backupDir            string         // for daily backup; "" disables automatic backups
	backupTempDir        string         // cache temporary directory for backup staging
	backupPrimaryDefault bool
	backupEncryptionKey  []byte
	torChecker           torHealthChecker         // optional; nil → tor_health is a no-op
	i2pChecker           i2pHealthChecker         // nil → i2p_health is not registered
	blocklistSources     []config.BlocklistSource // empty → blocklist_update is a no-op
	blocklistManager     *service.BlocklistManager
	securityData         *securitydata.Manager
	complianceRequired   bool // true → scheduled backups must be encrypted or are skipped
	// disk-usage ceiling from server.maintenance.cleanup.disk_threshold
	backupDiskThreshold         int
	diskLowConfig               config.DiskLowNotifyConfig
	operationalConfigMu         sync.RWMutex
	diskAlertMu                 sync.Mutex
	diskAlerts                  map[string]diskAlertState
	diskVolumeID                func(string) (string, error)
	diskCapacity                func(string) (uint64, uint64, error)
	databaseErrorConfig         config.DatabaseErrorNotifyConfig
	databaseAlertMu             sync.Mutex
	databaseAlert               databaseAlertState
	databaseErrorEmail          func(context.Context, time.Time, string) error
	databaseErrorRedactions     []string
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
	databaseMirrorSync          func(context.Context) error
	databaseMirrorSyncInterval  string
	sslRenewer                  func(context.Context) error
	sslRenewalMu                sync.RWMutex
	organizationPurge           func(context.Context) error
	updateRestart               func()
	updateFailureAudit          func(string, string, string) error

	auditSvc          *service.AuditService  // optional; nil → task runs are not audit-logged
	metrics           *appmetrics.Metrics    // optional; nil → task runs are not recorded to Prometheus
	domainSvc         *service.DomainService // optional; nil → domain_verification is a no-op
	webhooks          *notify.WebhookDispatcher
	notifications     *service.NotificationService
	diskLowEmail      func(context.Context, string, float64, uint64, int) error
	failureEmail      func(context.Context, string, string, string, time.Time) error
	failureEmailMu    sync.Mutex
	failureEmailState map[string]schedulerFailureEmailState
	keyservers        *securitykey.KeyserverPublisher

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
			ID: s.taskStateID(task), Name: task.name, Type: task.taskType,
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
		diskLowConfig:               config.DiskLowNotifyConfig{Enabled: true, ThresholdPercent: 85, Repeat: "24h"},
		diskAlerts:                  make(map[string]diskAlertState),
		databaseErrorConfig:         config.DatabaseErrorNotifyConfig{Enabled: true, Failures: 3, Repeat: "24h"},
		diskVolumeID:                appmetrics.DiskVolumeID,
		diskCapacity:                appmetrics.DiskCapacity,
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
		NVD:   securitydata.NVDConfig{Source: data.CVE.Source},
		Trivy: securitydata.TrivyConfig{Enabled: data.Trivy.Enabled, Source: data.Trivy.Source},
		Warnf: s.logf})
}

// SetBackupTempDir selects the pre-created cache temporary directory used to
// stage scheduled backup archives.
func (s *Scheduler) SetBackupTempDir(path string) {
	s.backupTempDir = path
}

func (s *Scheduler) SetBackupPrimaryDefault(isDefault bool) {
	s.backupPrimaryDefault = isDefault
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
// scheduler. Persisted values remain owned by the root update.* keys.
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

func (s *Scheduler) SetDiskLowEmailSender(sender func(context.Context, string, float64, uint64, int) error) {
	s.diskLowEmail = sender
}

func (s *Scheduler) SetFailureEmailSender(sender func(context.Context, string, string, string, time.Time) error) {
	s.failureEmail = sender
}

func (s *Scheduler) SetDiskLowConfig(cfg config.DiskLowNotifyConfig) {
	if cfg.ThresholdPercent < 1 || cfg.ThresholdPercent > 100 {
		cfg.ThresholdPercent = 85
	}
	if _, err := time.ParseDuration(cfg.Repeat); err != nil || cfg.Repeat == "" {
		cfg.Repeat = "24h"
	}
	s.operationalConfigMu.Lock()
	s.diskLowConfig = cfg
	s.operationalConfigMu.Unlock()
}

func (s *Scheduler) SetDatabaseErrorConfig(cfg config.DatabaseErrorNotifyConfig) {
	if cfg.Failures < 1 {
		cfg.Failures = 3
	}
	if repeat, err := time.ParseDuration(cfg.Repeat); err != nil || repeat <= 0 {
		cfg.Repeat = "24h"
	}
	s.operationalConfigMu.Lock()
	s.databaseErrorConfig = cfg
	s.operationalConfigMu.Unlock()
}

func (s *Scheduler) SetDatabaseErrorEmailSender(sender func(context.Context, time.Time, string) error) {
	s.databaseErrorEmail = sender
}

// HandleDatabaseDegraded sends the immediate database alert after a mirror
// transition, without waiting for the next scheduled probe.
func (s *Scheduler) HandleDatabaseDegraded(ctx context.Context, err error) {
	if s == nil {
		return
	}
	_ = s.recordDatabaseProbeState(ctx, err, true)
}

func (s *Scheduler) SetDatabaseErrorRedactions(values []string) {
	s.databaseErrorRedactions = append([]string(nil), values...)
}

// SetAuditService wires the audit-log writer after construction (mirrors
// SetTorChecker — server.go builds AuditService after the scheduler). When
// unset, task executions are simply not audit-logged.
func (s *Scheduler) SetAuditService(a *service.AuditService) {
	s.auditSvc = a
}

// SetUpdateFailureAudit wires the canonical audit.log writer for staged
// update failures. The delivery state is persisted only after this succeeds.
func (s *Scheduler) SetUpdateFailureAudit(record func(string, string, string) error) {
	s.updateFailureAudit = record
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

// SetNodeID uses the configured stable cluster identity for per-node scheduling.
func (s *Scheduler) SetNodeID(nodeID string) {
	if s == nil {
		return
	}
	if nodeID = strings.TrimSpace(nodeID); nodeID != "" {
		s.nodeID = nodeID
	}
}

// SetHealthProbe wires the cached health snapshot refresh before Start.
func (s *Scheduler) SetHealthProbe(probe func(context.Context) error) {
	s.healthProbe = probe
}

func (s *Scheduler) SetDatabaseMirrorSync(interval string, syncMirror func(context.Context) error) {
	if s == nil || syncMirror == nil {
		return
	}
	duration, err := time.ParseDuration(interval)
	if err != nil || duration <= 0 {
		interval = "30s"
	}
	s.databaseMirrorSyncInterval = interval
	s.databaseMirrorSync = syncMirror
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
		noRetry(&task{id: "ip_block_cleanup", name: "IP Block Cleanup", taskType: "global",
			schedule: "@every 1m", enabled: true, fn: s.cleanupExpiredIPBlocks}),
		noRetry(&task{id: "public_ip_refresh", name: "Public IP Refresh", taskType: "local",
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
		noRetry(&task{id: "replication_outbox_cleanup", name: "Replication Outbox Cleanup", taskType: "global",
			schedule: "0 3 * * *", enabled: true, fn: s.store.CleanupReplicationOutbox}),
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
		withRetry(&task{id: "backup_daily", name: "Backup Daily", taskType: "local",
			schedule: s.cfg.BackupCron, enabled: s.cfg.BackupEnabled, fn: s.runDailyBackup}),
		noRetry(&task{id: "backup_hourly", name: "Backup Hourly", taskType: "local",
			schedule: s.cfg.BackupHourlyCron, enabled: s.cfg.BackupHourlyEnabled, fn: s.runHourlyBackup}),
		withRetry(&task{id: "ssl_renewal", name: "SSL Renewal", taskType: "global",
			schedule: s.cfg.SSLRenewalCron, enabled: s.cfg.SSLRenewalEnabled, fn: s.renewSSL}),
		withRetry(&task{id: "geoip_update", name: "GeoIP Update", taskType: "local",
			schedule: s.cfg.GeoIPUpdateCron, enabled: s.cfg.GeoIPUpdateEnabled, fn: s.updateGeoIP}),
		withRetry(&task{id: "blocklist_update", name: "Blocklist Update", taskType: "local",
			schedule: s.cfg.BlocklistUpdateCron, enabled: s.cfg.BlocklistUpdateEnabled, fn: s.updateBlocklist}),
		withRetry(&task{id: "cve_update", name: "CVE Update", taskType: "local",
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
			schedule: configuredSchedule(s.cfg.Tasks, "database_check", "@every 1m"), enabled: true, fn: s.checkDatabase}),
		noRetry(&task{id: "disk_check", name: "Disk Space Check", taskType: "local",
			schedule: "@every 5m", enabled: true, fn: s.checkDiskSpace}),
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

	if s.databaseMirrorSync != nil {
		defs = append(defs, noRetry(&task{id: "database_mirror_sync", name: "Database Mirror Sync", taskType: "local",
			schedule: "@every " + s.databaseMirrorSyncInterval, enabled: true, fn: s.databaseMirrorSync}))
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
				if t.timeout <= 0 {
					t.timeout = defaultTaskTimeout(cs, time.Now(), s.loc)
				}
				s.tasks = append(s.tasks, t)
				continue
			}
			s.logf("[scheduler] addTasks: task %q has invalid schedule %q, skipping: %v", t.id, t.schedule, err)
			continue
		}
		t.cron = cs
		if t.timeout <= 0 {
			t.timeout = defaultTaskTimeout(cs, time.Now(), s.loc)
		}
		s.tasks = append(s.tasks, t)
	}
}

func (s *Scheduler) checkDiskSpace(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.backupDir != "" {
		if err := backup.SyncFallbackBackups(s.backupDir, s.dataDir); err != nil {
			s.logf("[scheduler] backup fallback sync failed; local backups are retained: %v", err)
		}
	}
	s.operationalConfigMu.RLock()
	diskConfig := s.diskLowConfig
	s.operationalConfigMu.RUnlock()
	if !diskConfig.Enabled {
		return nil
	}
	type volumeUsage struct {
		path  string
		total uint64
		free  uint64
	}
	volumes := make(map[string]volumeUsage)
	for _, path := range []string{s.dataDir, s.logDir, s.backupDir} {
		if strings.TrimSpace(path) == "" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		volumeID, err := s.diskVolumeID(path)
		if err != nil {
			return fmt.Errorf("identify disk volume for %s: %w", path, err)
		}
		if _, exists := volumes[volumeID]; exists {
			continue
		}
		total, free, err := s.diskCapacity(path)
		if err != nil {
			return fmt.Errorf("measure disk volume for %s: %w", path, err)
		}
		if total == 0 {
			return fmt.Errorf("measure disk volume for %s: total capacity is zero", path)
		}
		if free > total {
			free = total
		}
		volumes[volumeID] = volumeUsage{path: path, total: total, free: free}
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	repeat, err := time.ParseDuration(diskConfig.Repeat)
	if err != nil || repeat <= 0 {
		repeat = 24 * time.Hour
	}
	threshold := float64(diskConfig.ThresholdPercent)
	for volumeID, usage := range volumes {
		usedPercent := float64(usage.total-usage.free) / float64(usage.total) * 100
		s.diskAlertMu.Lock()
		alertState, alerted := s.diskAlerts[volumeID]
		if usedPercent <= threshold-5 {
			delete(s.diskAlerts, volumeID)
			s.diskAlertMu.Unlock()
			if alerted {
				s.logf("[scheduler] INFO Disk space recovered: path=%s used_percent=%.1f", usage.path, usedPercent)
			}
			continue
		}
		if usedPercent < threshold {
			s.diskAlertMu.Unlock()
			continue
		}
		s.diskAlertMu.Unlock()

		freeText := commonformat.Size("en", usage.free)
		s.logf("[scheduler] WARN Disk space low: path=%s used_percent=%.1f free=%s threshold_percent=%d", usage.path, usedPercent, freeText, diskConfig.ThresholdPercent)
		now := time.Now().UTC()
		inAppDue := s.notifications != nil && (alertState.inAppNotified.IsZero() || now.Sub(alertState.inAppNotified) >= repeat)
		emailDue := s.diskLowEmail != nil && (alertState.emailNotified.IsZero() || now.Sub(alertState.emailNotified) >= repeat)
		if !inAppDue && !emailDue {
			continue
		}
		if inAppDue {
			message := fmt.Sprintf("%s is %.1f%% used, with %s free (threshold %d%%).", usage.path, usedPercent, freeText, diskConfig.ThresholdPercent)
			title := fmt.Sprintf("Disk space low %s (%s)", volumeID, now.Format(time.RFC3339Nano))
			notifyCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := s.notifications.NotifyAdminsEvent(notifyCtx, "disk_low", "warning", title, message)
			cancel()
			if err != nil {
				s.logf("[scheduler] Disk space low in-app notification failed: %v", err)
			} else {
				alertState.inAppNotified = now
			}
		}
		if emailDue {
			emailCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := s.diskLowEmail(emailCtx, usage.path, usedPercent, usage.free, diskConfig.ThresholdPercent)
			cancel()
			if err != nil {
				s.logf("[scheduler] Disk space low email failed: %v", err)
			} else {
				alertState.emailNotified = now
			}
		}
		if !alertState.inAppNotified.IsZero() || !alertState.emailNotified.IsZero() {
			s.diskAlertMu.Lock()
			s.diskAlerts[volumeID] = alertState
			s.diskAlertMu.Unlock()
		}
	}
	return nil
}

func defaultTaskTimeout(schedule *cronSchedule, now time.Time, loc *time.Location) time.Duration {
	if schedule == nil {
		return time.Hour
	}
	first := schedule.Next(now, loc)
	second := schedule.Next(first, loc)
	gap := second.Sub(first)
	if gap <= 0 {
		return time.Hour
	}
	timeout := gap / 2
	if timeout > time.Hour {
		timeout = time.Hour
	}
	if timeout < 10*time.Second {
		timeout = 10 * time.Second
	}
	return timeout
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
			t.mu.Lock()
			recordSkipped := t.enabled && t.running && !now.Before(t.nextRun) && !t.skippedOccurrence
			if recordSkipped {
				t.skippedOccurrence = true
			}
			skippedAt := t.nextRun
			t.mu.Unlock()
			if recordSkipped {
				s.recordSkipped(t, skippedAt)
			}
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
	queryCtx, cancelQuery := context.WithTimeout(context.Background(), 5*time.Second)
	stateID := s.taskStateID(t)

	var nextRunUnix, runCount, failCount, storedEnabled int64
	var lastStatus, lastErrorS, storedSchedule string
	row := s.store.ServerDB.QueryRowContext(queryCtx,
		`SELECT next_run, run_count, fail_count, enabled, COALESCE(last_status,''), COALESCE(last_error,''), schedule FROM scheduler_tasks WHERE id = ?`, stateID)
	err := row.Scan(&nextRunUnix, &runCount, &failCount, &storedEnabled, &lastStatus, &lastErrorS, &storedSchedule)
	cancelQuery()

	if err != nil {
		// New task: insert with next_run computed from now, enabled seeded
		// from config (first run only).
		next := s.nextTaskRun(t, now)
		if t.enabled && s.needsInitialDataset(t) {
			next = now.Add(s.datasetStagger())
		}
		t.nextRun = next
		writeCtx, cancelWrite := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancelWrite()
		_, insErr := s.store.ServerDB.ExecContext(writeCtx,
			`INSERT INTO scheduler_tasks (id, name, task_type, enabled, schedule, next_run, run_count, fail_count)
			 VALUES (?, ?, ?, ?, ?, ?, 0, 0)
			 ON CONFLICT(id) DO UPDATE SET name=excluded.name, task_type=excluded.task_type, schedule=excluded.schedule`,
			stateID, t.name, t.taskType, boolToInt(t.enabled), t.schedule, next.Unix())
		if insErr != nil {
			s.logf("[scheduler] loadOrInitTaskState: init %s: %v", t.id, insErr)
		}
		return
	}
	writeCtx, cancelWrite := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelWrite()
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
		_, updErr := s.store.ServerDB.ExecContext(writeCtx,
			`UPDATE scheduler_tasks SET name=?, task_type=?, enabled=1, schedule=?, next_run=?, locked_by=NULL, locked_at=NULL WHERE id=?`,
			t.name, t.taskType, t.schedule, next.Unix(), stateID)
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
	_, updErr := s.store.ServerDB.ExecContext(writeCtx,
		`UPDATE scheduler_tasks SET name=?, task_type=?, enabled=?, locked_by=NULL, locked_at=NULL WHERE id=?`,
		t.name, t.taskType, boolToInt(t.enabled), stateID)
	if updErr != nil {
		s.logf("[scheduler] loadOrInitTaskState: sync %s: %v", t.id, updErr)
	}
	if t.enabled && s.needsInitialDataset(t) {
		t.nextRun = now.Add(s.datasetStagger())
		if _, err := s.store.ServerDB.ExecContext(writeCtx, `UPDATE scheduler_tasks SET next_run=? WHERE id=?`, t.nextRun.Unix(), stateID); err != nil {
			s.logf("[scheduler] loadOrInitTaskState: queue initial %s: %v", t.id, err)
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
		t.nextRun = s.nextTaskRun(t, now)
		_, _ = s.store.ServerDB.ExecContext(writeCtx, `UPDATE scheduler_tasks SET next_run=? WHERE id=?`, t.nextRun.Unix(), stateID)
	}
}

func (s *Scheduler) needsInitialDataset(t *task) bool {
	switch t.id {
	case "geoip_update":
		return s.geoip != nil && s.geoip.NeedsInitialDownload()
	case "blocklist_update":
		return s.blocklistManager != nil && s.blocklistManager.NeedsInitialDownload()
	case "cve_update":
		return s.securityData != nil && s.securityData.NeedsInitialNVDDownload()
	default:
		return false
	}
}

func (s *Scheduler) nextTaskRun(t *task, from time.Time) time.Time {
	next := t.cron.Next(from, s.loc)
	if t.taskType == "local" && isDatasetTask(t.id) {
		return next.Add(s.datasetStagger())
	}
	return next
}

func isDatasetTask(id string) bool {
	return id == "geoip_update" || id == "blocklist_update" || id == "cve_update"
}

func (s *Scheduler) datasetStagger() time.Duration {
	identity := s.nodeID
	if identity == "" {
		identity = "localhost"
	}
	hash := sha256.Sum256([]byte(identity))
	value := new(big.Int).SetBytes(hash[:])
	value.Mod(value, big.NewInt(1800))
	return time.Duration(value.Int64()) * time.Second
}

func (s *Scheduler) taskStateID(t *task) string {
	if t == nil {
		return ""
	}
	if t.taskType != "local" {
		return t.id
	}
	nodeID := strings.TrimSpace(s.nodeID)
	if nodeID == "" {
		nodeID = "localhost"
	}
	return t.id + "@" + nodeID
}

// runTask executes one task run: acquires the cluster lock for global tasks,
// runs fn, records scheduler_history + scheduler_tasks state, applies
// exponential retry/backoff on failure, and audit-logs the outcome. Per
// AI.md PART 19 "Task Execution Flow" / "Task Locking (Cluster Mode)".
func (s *Scheduler) runTask(t *task) {
	defer func() {
		t.mu.Lock()
		t.running = false
		t.skippedOccurrence = false
		t.mu.Unlock()
		if s.metrics != nil {
			s.metrics.SchedulerTasksRunning.WithLabelValues(t.id).Set(0)
		}
	}()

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

	lockHeld := false
	if t.taskType == "global" {
		if s.clusterService != nil {
			primary, err := s.clusterService.IsPrimary(runCtx, s.nodeID)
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
		if !s.acquireLockContext(runCtx, t) {
			s.logf("[scheduler] %s: lock held by another node, skipping this run", t.id)
			t.mu.Lock()
			t.nextRun = t.cron.Next(time.Now(), s.loc)
			t.mu.Unlock()
			return
		}
		lockHeld = true
		defer func() {
			if lockHeld {
				s.releaseLock(t)
			}
		}()
	}

	started := time.Now()
	startCtx, startCancel := context.WithTimeout(runCtx, 5*time.Second)
	_, startErr := s.store.ServerDB.ExecContext(startCtx, `UPDATE scheduler_tasks SET last_status = 'running', last_error = NULL WHERE id = ?`, s.taskStateID(t))
	startCancel()
	if startErr != nil {
		s.logf("[scheduler] %s: mark running: %v", t.id, startErr)
	}
	err := invokeTask(t.fn, runCtx)
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		err = fmt.Errorf("task exceeded its %s deadline", timeout)
	}
	if lockHeld {
		s.releaseLock(t)
		lockHeld = false
	}
	finished := time.Now()
	duration := finished.Sub(started)

	status := "success"
	errMsg := ""
	if err != nil {
		status = "failed"
		errMsg = err.Error()
	}

	t.mu.Lock()
	retrying := false
	if err != nil {
		t.attempt++
		t.retryAttempt++
		if t.maxRetries > 0 && t.retryAttempt <= t.maxRetries && (t.id != "cve_update" || securitydata.Retryable(err)) {
			retrying = true
			backoff := t.retryDelay
			for i := 1; i < t.retryAttempt; i++ {
				backoff *= 2
			}
			if t.maxRetryDelay > 0 && backoff > t.maxRetryDelay {
				backoff = t.maxRetryDelay
			}
			t.nextRun = finished.Add(backoff)
			status = "failed"
			s.logf("[scheduler] %s: run failed (attempt %d/%d), retrying in %s: %v", t.id, t.retryAttempt, t.maxRetries, backoff, err)
		} else {
			t.retryAttempt = 0
			t.nextRun = s.nextTaskRun(t, finished)
			s.logf("[scheduler] %s: run failed, giving up after %d attempt(s), next run %s: %v", t.id, t.attempt, t.nextRun.Format(time.RFC3339), err)
		}
	} else {
		t.attempt = 0
		t.retryAttempt = 0
		t.nextRun = s.nextTaskRun(t, finished)
	}
	nextRun := t.nextRun
	t.mu.Unlock()
	datasetTask := t.id == "geoip_update" || t.id == "blocklist_update" || t.id == "cve_update"
	dedicatedFailure := t.id == "database_check"
	failureEvent := "scheduler_error"
	switch t.id {
	case "backup_daily", "backup_hourly":
		failureEvent = "backup_failed"
	case "ssl_renewal":
		failureEvent = "ssl_renewal_failed"
	}
	terminalFailureCount := 0
	sendFailureEmail := false
	if err != nil && !retrying && !dedicatedFailure {
		terminalFailureCount, sendFailureEmail = s.recordFailureEmailState(t.id, finished, datasetTask, s.failureEmail != nil)
	}
	datasetFailureSuppressed := dedicatedFailure || datasetTask && terminalFailureCount < 3

	if s.forcedStop.Load() {
		return
	}
	if err == nil {
		s.resetFailureEmail(t.id)
	}
	s.recordRun(t, started, finished, status, errMsg, nextRun)
	postCtx, postCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer postCancel()
	if err != nil && !retrying && !datasetFailureSuppressed && s.notifications != nil {
		if notifyErr := s.notifications.NotifyAdminsEvent(postCtx, failureEvent, "error", "Scheduled task failed: "+t.name, "A scheduled task failed. Check the server log for details."); notifyErr != nil {
			s.logf("[scheduler] %s: failed to notify admins about task failure", t.id)
		}
	}
	if err != nil && !retrying && !datasetFailureSuppressed && s.webhooks != nil {
		if webhookErr := s.webhooks.Dispatch(postCtx, "admin", notify.WebhookEvent{
			Event: "scheduler.task_failed", Subject: "Scheduled task failed: " + t.name,
			Body:     "A scheduled task failed. Task ID: " + t.id + ". The detailed error remains in the server logs.",
			Severity: "critical", Timestamp: finished,
		}); webhookErr != nil {
			s.logf("[scheduler] %s: failed to queue admin webhook notification", t.id)
		}
	}
	if datasetFailureSuppressed {
		s.logf("[scheduler] %s: run failed; failure email suppressed until the third consecutive scheduled failure", t.id)
	}
	if err != nil && !retrying && sendFailureEmail && s.failureEmail != nil {
		if emailErr := s.failureEmail(postCtx, failureEvent, t.name, errMsg, nextRun); emailErr != nil {
			s.logf("[scheduler] %s: failed to send task failure email", t.id)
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
		auditCtx := service.WithAuditSource(postCtx, "scheduler")
		if aerr := s.auditSvc.RecordEvent(auditCtx, nil, "system", "scheduler_task_run", "scheduler:"+t.id, details, "", ""); aerr != nil {
			s.logf("[scheduler] %s: failed to audit-log run: %v", t.id, aerr)
		}
	}
}

func (s *Scheduler) recordFailureEmailState(taskID string, now time.Time, dataset, emailEnabled bool) (int, bool) {
	if s.store == nil || !s.store.ClusterEnabled() {
		s.failureEmailMu.Lock()
		defer s.failureEmailMu.Unlock()
		if s.failureEmailState == nil {
			s.failureEmailState = make(map[string]schedulerFailureEmailState)
		}
		state := s.failureEmailState[taskID]
		state.failures++
		send := (!dataset || state.failures >= 3) && emailEnabled && (state.lastNotified == 0 || now.Unix()-state.lastNotified >= int64((24*time.Hour)/time.Second))
		if send {
			state.lastNotified = now.Unix()
		}
		s.failureEmailState[taskID] = state
		return state.failures, send
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	notifiedKey := "scheduler.notified." + taskID
	failuresKey := "scheduler.failures." + taskID
	conflictErr := errors.New("scheduler failure email state changed concurrently")
	lastConflict := ""
	for attempt := 0; attempt < 5; attempt++ {
		var state schedulerFailureEmailState
		claimed := false
		err := s.store.WriteServer(ctx, func(tx *sql.Tx) error {
			readValue := func(key string) (string, bool, error) {
				var value string
				err := tx.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, key).Scan(&value)
				if errors.Is(err, sql.ErrNoRows) {
					return "", false, nil
				}
				return value, err == nil, err
			}
			writeValue := func(key, oldValue, value string, missing bool) error {
				if missing {
					var result sql.Result
					var insertErr error
					switch s.store.DriverName() {
					case "mysql", "mariadb":
						result, insertErr = tx.ExecContext(ctx, `INSERT IGNORE INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,'',?,?)`, key, value, now.UTC())
					case "sqlserver", "mssql":
						result, insertErr = tx.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) SELECT ?, '', ?, ? WHERE NOT EXISTS (SELECT 1 FROM srv_cluster_state WITH (UPDLOCK,HOLDLOCK) WHERE key=? AND node_id='')`, key, value, now.UTC(), key)
					default:
						result, insertErr = tx.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,'',?,?) ON CONFLICT(key,node_id) DO NOTHING`, key, value, now.UTC())
					}
					if insertErr != nil {
						return insertErr
					}
					inserted, rowsErr := result.RowsAffected()
					if rowsErr != nil {
						return rowsErr
					}
					if inserted != 1 {
						lastConflict = fmt.Sprintf("insert %s affected %d rows", key, inserted)
						return conflictErr
					}
					return nil
				}
				result, err := tx.ExecContext(ctx, `UPDATE srv_cluster_state SET value=?,updated_at=? WHERE key=? AND node_id='' AND value=?`, value, now.UTC(), key, oldValue)
				if err != nil {
					return err
				}
				updated, err := result.RowsAffected()
				if err != nil {
					return err
				}
				if updated != 1 {
					lastConflict = fmt.Sprintf("update %s from %q to %q affected %d rows", key, oldValue, value, updated)
					return conflictErr
				}
				return nil
			}

			previousFailures, failuresExists, err := readValue(failuresKey)
			if err != nil {
				return err
			}
			previousNotified, notifiedExists, err := readValue(notifiedKey)
			if err != nil {
				return err
			}
			if failuresExists {
				state.failures, _ = strconv.Atoi(previousFailures)
			}
			state.failures++
			if notifiedExists {
				state.lastNotified, _ = strconv.ParseInt(previousNotified, 10, 64)
			}
			claimed = (!dataset || state.failures >= 3) && emailEnabled && (state.lastNotified == 0 || now.Unix()-state.lastNotified >= int64((24*time.Hour)/time.Second))
			if err := writeValue(failuresKey, previousFailures, strconv.Itoa(state.failures), !failuresExists); err != nil {
				return err
			}
			if claimed {
				value := strconv.FormatInt(state.lastNotified, 10)
				if claimed {
					value = strconv.FormatInt(now.Unix(), 10)
				}
				return writeValue(notifiedKey, previousNotified, value, !notifiedExists)
			}
			return nil
		})
		if err != nil {
			if errors.Is(err, conflictErr) {
				continue
			}
			s.logf("[scheduler] %s: failed to update cluster failure email state", taskID)
			return 0, false
		}
		return state.failures, claimed
	}
	s.logf("[scheduler] %s: cluster failure email state remained contended: %s", taskID, lastConflict)
	return 0, false
}

func (s *Scheduler) resetFailureEmail(taskID string) {
	if s.store != nil && s.store.ClusterEnabled() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := s.store.ServerDB.ExecContext(ctx, `DELETE FROM srv_cluster_state WHERE key IN (?,?) AND node_id=''`, "scheduler.notified."+taskID, "scheduler.failures."+taskID); err != nil {
			s.logf("[scheduler] %s: failed to reset cluster failure email state", taskID)
		}
		return
	}
	s.failureEmailMu.Lock()
	delete(s.failureEmailState, taskID)
	s.failureEmailMu.Unlock()
}

func invokeTask(fn func(context.Context) error, ctx context.Context) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("task panicked: %v", recovered)
		}
	}()
	return fn(ctx)
}

// acquireLock attempts to claim the distributed lock for a global task.
// The lease is twice the task timeout with a 10-minute minimum, per AI.md
// PART 5 scheduler task configuration. With no cluster peers this succeeds.
func (s *Scheduler) acquireLock(t *task) bool {
	return s.acquireLockContext(s.taskCtx, t)
}

func (s *Scheduler) acquireLockContext(parent context.Context, t *task) bool {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()

	lease := 2 * t.timeout
	if lease < 10*time.Minute {
		lease = 10 * time.Minute
	}
	staleBefore := time.Now().Add(-lease).Unix()
	res, err := s.store.ServerDB.ExecContext(ctx,
		`UPDATE scheduler_tasks SET locked_by=?, locked_at=? WHERE id=? AND (locked_by IS NULL OR locked_by='' OR locked_at < ?)`,
		s.nodeID, time.Now().Unix(), s.taskStateID(t), staleBefore)
	if err != nil {
		s.logf("[scheduler] %s: acquireLock: %v", t.id, err)
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

func (s *Scheduler) releaseLock(t *task) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := s.store.ServerDB.ExecContext(ctx,
		`UPDATE scheduler_tasks SET locked_by=NULL, locked_at=NULL WHERE id=? AND locked_by=?`, s.taskStateID(t), s.nodeID)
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
		s.taskStateID(t), started.Unix(), finished.Unix(), status, nullIfEmpty(errMsg), durationMs)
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
		finished.Unix(), status, errArg, nextRun.Unix(), runInc, failInc, s.taskStateID(t))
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

func (s *Scheduler) recordSkipped(t *task, scheduled time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := s.store.ServerDB.ExecContext(ctx,
		`INSERT INTO scheduler_history (task_id, started_at, finished_at, status, error, duration_ms) VALUES (?, ?, ?, 'skipped', NULL, 0)`,
		s.taskStateID(t), scheduled.Unix(), time.Now().Unix())
	if err != nil {
		s.logf("[scheduler] %s: record skipped occurrence: %v", t.id, err)
	}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// cleanupTokens removes expired token-related state from users.db.
func (s *Scheduler) cleanupTokens(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	// Invites use INTEGER unix-second expiries (see password_resets convention),
	// so they are compared against time.Now().Unix(), not a DATETIME.
	invRes, err := execDatabaseWriteWithTimeout(ctx, s.store.UsersDB, 60*time.Second,
		`DELETE FROM invites WHERE expires_at < ?`,
		time.Now().Unix(),
	)
	if err != nil {
		return fmt.Errorf("cleanupTokens (invites): %w", err)
	}
	if in, _ := invRes.RowsAffected(); in > 0 {
		s.logf("[scheduler] cleanupTokens: removed %d expired invites", in)
	}
	deliveryRes, err := execDatabaseWriteWithTimeout(ctx, s.store.UsersDB, 60*time.Second, `DELETE FROM delivery_views WHERE expires_at <= ?`, time.Now().UTC().Unix())
	if err != nil {
		return fmt.Errorf("cleanupTokens (delivery views): %w", err)
	}
	if count, _ := deliveryRes.RowsAffected(); count > 0 {
		s.logf("[scheduler] cleanupTokens: removed %d expired one-use delivery views", count)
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
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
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
	return nil
}

func (s *Scheduler) cleanupExpiredIPBlocks(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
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
		return s.recordDatabaseProbe(ctx, errors.New("database connection probe failed"))
	}
	checkCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return s.recordDatabaseProbe(ctx, s.store.CheckDatabase(checkCtx))
}

func (s *Scheduler) recordDatabaseProbe(ctx context.Context, probeErr error) error {
	return s.recordDatabaseProbeState(ctx, probeErr, false)
}

func (s *Scheduler) recordDatabaseProbeState(ctx context.Context, probeErr error, degradedTransition bool) error {
	now := time.Now().UTC()
	degraded := degradedTransition || s.store != nil && s.store.Degraded()
	if probeErr == nil && degraded {
		probeErr = errors.New("database mirror recovery is incomplete")
	}
	s.operationalConfigMu.RLock()
	databaseConfig := s.databaseErrorConfig
	s.operationalConfigMu.RUnlock()
	safeError := ""
	if probeErr != nil {
		safeError = sanitizeDatabaseProbeError(probeErr.Error(), s.databaseErrorRedactions)
	}
	s.databaseAlertMu.Lock()
	previous := s.databaseAlert
	if probeErr == nil {
		s.databaseAlert = databaseAlertState{}
		s.databaseAlertMu.Unlock()
		if previous.failures > 0 {
			s.logf("[scheduler] INFO Database connection recovered")
		}
		return nil
	}
	if !databaseConfig.Enabled {
		s.databaseAlertMu.Unlock()
		return fmt.Errorf("database connection probe failed: %s", safeError)
	}
	if s.databaseAlert.failures == 0 {
		s.databaseAlert.since = now
	}
	s.databaseAlert.failures++
	threshold := databaseConfig.Failures
	if threshold < 1 {
		threshold = 3
	}
	repeat, err := time.ParseDuration(databaseConfig.Repeat)
	if err != nil || repeat <= 0 {
		repeat = 24 * time.Hour
	}
	due := (s.databaseAlert.failures >= threshold || degraded) && !s.databaseAlert.notifying && (s.databaseAlert.lastNotified.IsZero() || now.Sub(s.databaseAlert.lastNotified) >= repeat)
	if due {
		s.databaseAlert.notifying = true
	}
	logDegraded := degraded && (s.databaseAlert.lastDegradedLog.IsZero() || now.Sub(s.databaseAlert.lastDegradedLog) >= 15*time.Minute)
	if logDegraded {
		s.databaseAlert.lastDegradedLog = now
	}
	since := s.databaseAlert.since
	failures := s.databaseAlert.failures
	s.databaseAlertMu.Unlock()

	// Database errors can contain DSNs; only the sanitized form enters logs or mail.
	s.logf("[scheduler] WARN database_check probe failed (consecutive_failures=%d): %s", failures, safeError)
	if logDegraded {
		s.logf("[scheduler] ERROR %s", store.DatabaseDegradedMessage())
	}
	if due {
		s.logf("[scheduler] ERROR Database connection failed since %s: %s", since.Format(time.RFC3339), safeError)
		var deliveryErr error
		if degraded && s.notifications != nil {
			notifyCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := s.notifications.NotifyAdminsEvent(notifyCtx, "database_error", "error", "Database connection problem", "The remote database is unreachable. The server is running from its local SQLite mirror.")
			cancel()
			if err != nil {
				deliveryErr = errors.Join(deliveryErr, err)
				s.logf("[scheduler] database_error notification delivery failed")
			}
		}
		if s.databaseErrorEmail != nil {
			emailCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := s.databaseErrorEmail(emailCtx, since, safeError)
			cancel()
			if err != nil {
				deliveryErr = errors.Join(deliveryErr, err)
				s.logf("[scheduler] database_error email delivery failed")
			}
		}
		if deliveryErr == nil {
			s.databaseAlertMu.Lock()
			s.databaseAlert.lastNotified = now
			s.databaseAlert.notifying = false
			s.databaseAlertMu.Unlock()
		} else {
			s.databaseAlertMu.Lock()
			s.databaseAlert.notifying = false
			s.databaseAlertMu.Unlock()
		}
	}
	return fmt.Errorf("database connection probe failed: %s", safeError)
}

var databaseURLCredentials = regexp.MustCompile(`(?i)(://)[^/@\s]+(@)`)
var databaseDSNPassword = regexp.MustCompile(`(?i)(password\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;]+)`)

func sanitizeDatabaseProbeError(message string, secrets []string) string {
	for _, secret := range secrets {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "xxxxx")
		}
	}
	message = databaseURLCredentials.ReplaceAllString(message, `${1}xxxxx${2}`)
	message = databaseDSNPassword.ReplaceAllString(message, `${1}xxxxx`)
	message = strings.Join(strings.Fields(message), " ")
	if len(message) > 512 {
		message = message[:512]
	}
	if message == "" {
		return "database connection probe failed"
	}
	return message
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
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	res, err := execDatabaseWriteWithTimeout(ctx, s.store.UsersDB, 60*time.Second,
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
		path, pathErr := config.ResolveLogPath(s.logDir, policy.File)
		if pathErr != nil {
			s.logf("[scheduler] log_rotation: invalid path %s: %v", policy.File, pathErr)
			continue
		}
		archiveDir, archiveName := filepath.Dir(path), filepath.Base(path)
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

		archivePath := nextLogArchivePath(archiveDir, archiveName, now, policy.Compress)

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
		path, pathErr := config.ResolveLogPath(s.logDir, policy.File)
		if pathErr != nil {
			s.logf("[scheduler] log_rotation: invalid path %s: %v", policy.File, pathErr)
			continue
		}
		policy.File = filepath.Base(path)
		count, err := pruneLogArchives(filepath.Dir(path), policy, now)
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
	case keep == "0" || keep == "none" || keep == "":
		for i := range remove {
			remove[i] = true
		}
	case strings.HasSuffix(keep, "d") || strings.HasSuffix(keep, "w") || strings.HasSuffix(keep, "mo") || strings.HasSuffix(keep, "m") || strings.HasSuffix(keep, "y"):
		unit := ""
		for _, suffix := range []string{"mo", "d", "w", "y", "m"} {
			if strings.HasSuffix(keep, suffix) {
				unit = suffix
				break
			}
		}
		amount, parseErr := strconv.Atoi(strings.TrimSuffix(keep, unit))
		if parseErr != nil || amount < 1 {
			for i := range remove {
				remove[i] = true
			}
		} else {
			cutoff := now
			switch unit {
			case "d":
				cutoff = now.AddDate(0, 0, -amount)
			case "w":
				cutoff = now.AddDate(0, 0, -7*amount)
			case "mo":
				cutoff = now.AddDate(0, -amount, 0)
			case "y":
				cutoff = now.AddDate(-amount, 0, 0)
			case "m":
				cutoff = now.Add(-time.Duration(amount) * time.Minute)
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
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	now := time.Now().Unix()
	var total int64
	var firstErr error

	resAdmin, err := execDatabaseWriteWithTimeout(ctx, s.store.ServerDB, 60*time.Second,
		`DELETE FROM admin_sessions WHERE expires_at < ?`, now)
	if err != nil {
		firstErr = fmt.Errorf("admin_sessions: %w", err)
	} else {
		n, _ := resAdmin.RowsAffected()
		total += n
	}

	resUser, err := execDatabaseWriteWithTimeout(ctx, s.store.UsersDB, 60*time.Second,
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

func execDatabaseWriteWithTimeout(ctx context.Context, db store.DatabaseAccess, timeout time.Duration, query string, args ...any) (sql.Result, error) {
	if writer, ok := db.(interface {
		ExecContextWithTimeout(context.Context, time.Duration, string, ...any) (sql.Result, error)
	}); ok {
		return writer.ExecContextWithTimeout(ctx, timeout, query, args...)
	}
	writeCtx, cancelWrite := context.WithTimeout(ctx, timeout)
	defer cancelWrite()
	return db.ExecContext(writeCtx, query, args...)
}

// renewSSL checks and renews Let's Encrypt certificates expiring within 30 days.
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
	beforeBackup, snapshotErr := snapshotBackupArchives(s.backupDir, s.dataDir)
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
		TempDir:              s.backupTempDir,
		Password:             password,
		ComplianceRequired:   s.complianceRequired,
		CreatedBy:            "scheduler",
		DiskThreshold:        s.backupDiskThreshold,
		RecordDefaultPrimary: s.backupPrimaryDefault,
		AppSecrets:           secrets,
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
	beforeRetention, _ := snapshotBackupArchives(s.backupDir, s.dataDir)
	directories, directoryErr := backup.ArchiveDirectories(s.backupDir, s.dataDir)
	var retentionErr error
	if directoryErr != nil {
		retentionErr = directoryErr
	}
	for _, directory := range directories {
		if err := backup.ApplyRetention(directory, retention); err != nil && retentionErr == nil {
			retentionErr = err
		}
	}
	if retentionErr != nil {
		s.logf("[scheduler] backup: retention sweep failed: %v", retentionErr)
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
	beforeBackup, err := snapshotBackupArchives(s.backupDir, s.dataDir)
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
	opts := backup.Options{TempDir: s.backupTempDir, Password: password, ComplianceRequired: s.complianceRequired, CreatedBy: "scheduler", DiskThreshold: s.backupDiskThreshold, RecordDefaultPrimary: s.backupPrimaryDefault, AppSecrets: secrets}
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
	beforeRetention, _ := snapshotBackupArchives(s.backupDir, s.dataDir)
	directories, directoryErr := backup.ArchiveDirectories(s.backupDir, s.dataDir)
	var retentionErr error
	if directoryErr != nil {
		retentionErr = directoryErr
	}
	for _, directory := range directories {
		if err := backup.ApplyRetention(directory, retention); err != nil && retentionErr == nil {
			retentionErr = err
		}
	}
	if retentionErr != nil {
		s.logf("[scheduler] backup_hourly: retention sweep failed: %v", retentionErr)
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

func snapshotBackupArchives(dir string, dataDirs ...string) (map[string]backupArchiveState, error) {
	var archivePaths []string
	if len(dataDirs) > 0 {
		var err error
		archivePaths, err = backup.ArchivePaths(dir, dataDirs[0])
		if err != nil {
			return nil, err
		}
	} else {
		entries, err := os.ReadDir(dir)
		if os.IsNotExist(err) {
			return map[string]backupArchiveState{}, nil
		}
		if err != nil {
			return nil, err
		}
		archivePaths = make([]string, 0, len(entries))
		for _, entry := range entries {
			if !entry.IsDir() && (strings.HasSuffix(entry.Name(), ".tar.gz") || strings.HasSuffix(entry.Name(), ".tar.gz.enc")) {
				archivePaths = append(archivePaths, filepath.Join(dir, entry.Name()))
			}
		}
	}
	archives := make(map[string]backupArchiveState, len(archivePaths))
	for _, path := range archivePaths {
		info, err := os.Stat(path)
		if err == nil && info.Mode().IsRegular() {
			archives[filepath.Base(path)] = backupArchiveState{size: info.Size(), modTime: info.ModTime()}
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
	after, err := snapshotBackupArchives(s.backupDir, s.dataDir)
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
		path, findErr := backup.FindArchive(s.backupDir, s.dataDir, name)
		manifest, err := backup.ReadManifest(path, password)
		if findErr != nil {
			err = findErr
		}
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
	after, err := snapshotBackupArchives(s.backupDir, s.dataDir)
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
		if err := s.downloadToFile(ctx, src.URL, filepath.Join(dir, sanitizeFilename(src.Name)+".txt")); err != nil {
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
// update.defer against each release's GitHub publication time. The manual
// updater intentionally bypasses this scheduled-only age filter.
func (s *Scheduler) checkForUpdate(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	if err := s.reportPendingStagedUpdateFailure(ctx); err != nil {
		return fmt.Errorf("update_check: report prior staged update failure: %w", err)
	}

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
		notifyCtx, notifyCancel := context.WithTimeout(ctx, 5*time.Second)
		err := s.notifications.NotifyAdminsEvent(notifyCtx, "update_available", "info", title, message)
		notifyCancel()
		if err != nil {
			s.logf("[scheduler] update_check: notify update available: %v", err)
		}
	}

	if !autoInstall {
		return nil
	}
	if failure, failureErr := updater.ReadStagedUpdateFailure(s.dataDir); failureErr == nil && failure.Version == release.TagName && failure.AuditRecorded && failure.NotificationSent {
		s.logf("[scheduler] update_check: release %s already failed; waiting for a newer release", release.TagName)
		return nil
	}

	if !paths.IsSystemMode() || runtime.GOOS == "windows" {
		if s.auditSvc != nil {
			reason := "not_elevated"
			if runtime.GOOS == "windows" {
				reason = "windows_service"
			}
			details, _ := json.Marshal(map[string]string{"reason": reason, "version": release.TagName})
			if err := s.auditSvc.RecordEvent(ctx, nil, "system", "update.install_skipped", "app", string(details), "", ""); err != nil {
				s.logf("[scheduler] update_check: audit install-skipped event: %v", err)
			}
		}
		s.logf("[scheduler] update_check: auto-install skipped for %s because the server did not start elevated", release.TagName)
		return nil
	}
	if err := updater.StageUpdate(ctx, release, s.dataDir); err != nil {
		failure, failureErr := updater.ReadStagedUpdateFailure(s.dataDir)
		if failureErr == nil && failure.Version == release.TagName {
			if reportErr := s.reportStagedUpdateFailure(ctx, failure); reportErr != nil {
				return errors.Join(fmt.Errorf("update_check: stage %s: %w", release.TagName, err), reportErr)
			}
		}
		return fmt.Errorf("update_check: stage %s: %w", release.TagName, err)
	}
	if s.notifications != nil {
		message := fmt.Sprintf("Release %s is staged and will be applied after a service restart.", release.TagName)
		notifyCtx, notifyCancel := context.WithTimeout(ctx, 5*time.Second)
		err := s.notifications.NotifyAdminsEvent(notifyCtx, "update_staged", "warning", "Update staged: "+release.TagName, message)
		notifyCancel()
		if err != nil {
			s.logf("[scheduler] update_check: notify staged update: %v", err)
		}
	}
	if s.auditSvc != nil {
		details, _ := json.Marshal(map[string]string{"version": release.TagName})
		if err := s.auditSvc.RecordEvent(ctx, nil, "system", "update.staged", "app", string(details), "", ""); err != nil {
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

func (s *Scheduler) reportPendingStagedUpdateFailure(ctx context.Context) error {
	failure, err := updater.ReadStagedUpdateFailure(s.dataDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read staged update failure: %w", err)
	}
	return s.reportStagedUpdateFailure(ctx, failure)
}

func (s *Scheduler) reportStagedUpdateFailure(ctx context.Context, failure updater.StagedUpdateFailure) error {
	if err := s.recordStagedUpdateFailureAudit(failure); err != nil {
		return err
	}
	persisted, err := updater.ReadStagedUpdateFailure(s.dataDir)
	if err != nil {
		return fmt.Errorf("read staged update failure before notification: %w", err)
	}
	if persisted.Version != failure.Version {
		return errors.New("staged update failure changed during notification delivery")
	}
	if persisted.NotificationSent {
		return nil
	}
	if s.notifications == nil {
		return errors.New("update_failed notification service is unavailable")
	}
	notifyCtx, notifyCancel := context.WithTimeout(ctx, 5*time.Second)
	err = s.notifications.NotifyAdminsEvent(notifyCtx, "update_failed", "error", "Update failed: "+persisted.Version, persisted.Reason)
	notifyCancel()
	if err != nil {
		return fmt.Errorf("notify Server Admins about staged update failure: %w", err)
	}
	if err := updater.UpdateStagedUpdateFailureDelivery(s.dataDir, false, true); err != nil {
		return fmt.Errorf("persist update_failed notification delivery: %w", err)
	}
	return nil
}

func (s *Scheduler) recordStagedUpdateFailureAudit(failure updater.StagedUpdateFailure) error {
	persisted, err := updater.ReadStagedUpdateFailure(s.dataDir)
	if err != nil {
		return fmt.Errorf("read staged update failure before audit delivery: %w", err)
	}
	if persisted.Version != failure.Version {
		return errors.New("staged update failure changed during audit delivery")
	}
	failure = persisted
	if failure.AuditRecorded {
		return nil
	}
	if s.updateFailureAudit == nil {
		return errors.New("update.failed audit.log writer is unavailable")
	}
	if err := s.updateFailureAudit(failure.Version, failure.FailureStage, failure.Reason); err != nil {
		return fmt.Errorf("record update.failed audit event: %w", err)
	}
	if err := updater.UpdateStagedUpdateFailureDelivery(s.dataDir, true, false); err != nil {
		return fmt.Errorf("persist update.failed audit delivery: %w", err)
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
func (s *Scheduler) downloadToFile(ctx context.Context, url, dest string) error {
	requestCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 30 * time.Second}
	tmp := dest + ".tmp"
	err := httpretry.DoWithResponse(requestCtx, client, 3, time.Second, func(attemptCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(attemptCtx, http.MethodGet, url, nil)
	}, func(response *http.Response) error {
		if response.StatusCode != http.StatusOK {
			return httpretry.StatusError(response)
		}
		f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
		if err != nil {
			return fmt.Errorf("create temp file: %w", err)
		}
		_, copyErr := io.Copy(f, response.Body)
		closeErr := f.Close()
		if copyErr != nil || closeErr != nil {
			removeErr := os.Remove(tmp)
			return errors.Join(copyErr, closeErr, removeErr)
		}
		return nil
	})
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("GET %s: %w", url, err)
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
	if err := s.torChecker.RequestRestart(ctx); err != nil {
		return fmt.Errorf("tor_health: restart failed: %w", err)
	}
	s.logf("[scheduler] tor_health: Tor restart requested")
	return nil
}

// checkI2PHealth verifies the application-owned I2P provider and restarts it when needed.
func (s *Scheduler) checkI2PHealth(ctx context.Context) error {
	if s.i2pChecker == nil || s.i2pChecker.IsRunning() {
		return nil
	}
	s.logf("[scheduler] i2p_health: I2P provider is not running — attempting restart")
	if err := s.i2pChecker.RequestRestart(ctx); err != nil {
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
