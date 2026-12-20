package scheduler

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/updater"
	_ "modernc.org/sqlite"
)

// testConfig returns a SchedulerConfig with all built-in tasks enabled on
// valid schedules, mirroring config.DefaultConfig()'s Scheduler section, so
// addTasks() registers the full built-in task set from AI.md PART 19.
func testConfig() config.SchedulerConfig {
	return config.SchedulerConfig{
		Timezone:                      "UTC",
		CatchUpWindow:                 "1h",
		MaxRetries:                    3,
		RetryDelay:                    "5m",
		SessionCleanupCron:            "@every 15m",
		SessionCleanupEnabled:         true,
		TokenCleanupCron:              "@every 15m",
		TokenCleanupEnabled:           true,
		ExpireURLsCron:                "30 2 * * *",
		ExpireURLsEnabled:             true,
		LogRotationCron:               "0 0 * * *",
		LogRotationEnabled:            true,
		BackupCron:                    "0 2 * * *",
		BackupEnabled:                 true,
		BackupHourlyCron:              "@hourly",
		BackupHourlyEnabled:           false,
		SSLRenewalCron:                "0 3 * * *",
		SSLRenewalEnabled:             true,
		GeoIPUpdateCron:               "0 3 * * 0",
		GeoIPUpdateEnabled:            true,
		BlocklistUpdateCron:           "0 4 * * *",
		BlocklistUpdateEnabled:        true,
		CVEUpdateCron:                 "0 5 * * *",
		CVEUpdateEnabled:              true,
		UpdateCheckCron:               "0 6 * * *",
		UpdateCheckEnabled:            true,
		UpdateBranch:                  "stable",
		HealthcheckCron:               "@every 5m",
		HealthcheckEnabled:            true,
		TorHealthCron:                 "@every 10m",
		TorHealthEnabled:              true,
		ClusterHeartbeatCron:          "@every 30s",
		ClusterHeartbeatEnabled:       true,
		DomainVerificationCron:        "@every 30m",
		DomainVerificationEnabled:     true,
		CustomDomainSSLRenewalCron:    "0 4 * * *",
		CustomDomainSSLRenewalEnabled: true,
	}
}

// newTestStore opens a real Store backed by on-disk SQLite (modernc.org/sqlite,
// pure Go per AI.md PART 3) with the full production schema applied via
// store.Open/InitSchema, inside a t.TempDir() (never the project tree, per
// testing-rules.md). This gives scheduler tests the real scheduler_tasks /
// scheduler_history / api_tokens / admin_sessions / user_sessions / urls
// schemas instead of a hand-duplicated subset.
func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// newTestScheduler builds a Scheduler wired to a fresh test store with the
// full built-in task config, but does not call Start() — callers drive the
// internal methods (addTasks/loadOrInitTaskState/runTask/tick) directly so
// tests do not depend on the real 15s ticker.
func newTestScheduler(t *testing.T) *Scheduler {
	t.Helper()
	st := newTestStore(t)
	return New(st, "", "", "", "", "1.0.0", nil, config.SecurityConfig{}, false, config.BackupRetentionConfig{}, testConfig())
}

func TestMissingNVDDataQueuesInitialUpdateAtStartup(t *testing.T) {
	s := newTestScheduler(t)
	s.dataDir = t.TempDir()
	s.SetDataConfig(config.DefaultConfig().Data)
	s.addTasks()

	var cveTask *task
	for _, candidate := range s.tasks {
		if candidate.id == "cve_update" {
			cveTask = candidate
			break
		}
	}
	if cveTask == nil {
		t.Fatal("cve_update task was not registered")
	}

	now := time.Now().UTC()
	s.loadOrInitTaskState(cveTask, now)
	if cveTask.nextRun.After(now) {
		t.Fatalf("first CVE update scheduled for %s, want immediate startup run at or before %s", cveTask.nextRun, now)
	}
	var persisted int64
	if err := s.store.ServerDB.QueryRow(`SELECT next_run FROM scheduler_tasks WHERE id='cve_update'`).Scan(&persisted); err != nil {
		t.Fatalf("read persisted CVE task time: %v", err)
	}
	if time.Unix(persisted, 0).After(now) {
		t.Fatalf("persisted first CVE update scheduled for %s, want immediate startup run", time.Unix(persisted, 0))
	}
}

func TestPersistScheduledUpdateCheck(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	if err := persistScheduledUpdateCheck(ctx, st, "beta", "20261201060000-beta", nil); err != nil {
		t.Fatalf("persist current release: %v", err)
	}
	if err := persistScheduledUpdateCheck(ctx, st, "beta", "20261201060000-beta", &updater.Release{TagName: "20261202120000-beta"}); err != nil {
		t.Fatalf("persist available release: %v", err)
	}
	var channel, current, latest string
	var available bool
	var checkedAt int64
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT channel,current_version,latest_version,available,checked_at FROM update_check_state WHERE id='server'`).Scan(&channel, &current, &latest, &available, &checkedAt); err != nil {
		t.Fatalf("read persisted update result: %v", err)
	}
	if channel != "beta" || current != "20261201060000-beta" || latest != "20261202120000-beta" || !available || checkedAt <= 0 {
		t.Fatalf("persisted update check = %q %q %q %t %d", channel, current, latest, available, checkedAt)
	}
}

func TestNewFallsBackToUTCAndDefaultCatchUpWindow(t *testing.T) {
	st := newTestStore(t)
	s := New(st, "", "", "", "", "1.0.0", nil, config.SecurityConfig{}, false, config.BackupRetentionConfig{}, config.SchedulerConfig{
		Timezone:      "not-a-real-timezone",
		CatchUpWindow: "not-a-duration",
	})
	if s.loc != time.UTC {
		t.Errorf("loc = %v, want UTC", s.loc)
	}
	if s.catchUpWindow != time.Hour {
		t.Errorf("catchUpWindow = %v, want 1h", s.catchUpWindow)
	}
}

func TestIPBlockCleanupTaskMarksExpiredBlocksReleased(t *testing.T) {
	s := newTestScheduler(t)
	now := time.Now().UTC()
	if _, err := s.store.UsersDB.Exec(`INSERT INTO security_ip_blocks(ip,cidr,type,reason,blocked_at,expires_at,offense_count,auto_blocked) VALUES(?,'','temporary','test',?,?,0,1)`, "203.0.113.90", now.Add(-time.Hour).Unix(), now.Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := s.cleanupExpiredIPBlocks(context.Background()); err != nil {
		t.Fatalf("cleanupExpiredIPBlocks: %v", err)
	}
	var released sql.NullInt64
	if err := s.store.UsersDB.QueryRow(`SELECT released_at FROM security_ip_blocks WHERE ip=?`, "203.0.113.90").Scan(&released); err != nil {
		t.Fatal(err)
	}
	if !released.Valid || released.Int64 != now.Add(-time.Minute).Unix() {
		t.Fatalf("released_at = %+v, want expiry timestamp %d", released, now.Add(-time.Minute).Unix())
	}
}

func TestAddTasksRegistersAllBuiltinTasks(t *testing.T) {
	s := newTestScheduler(t)
	s.addTasks()

	// AI.md PART 19 built-ins, PART 35/36 retention tasks, and optional
	// Standalone tasks include federation, billing, privacy and public-IP hooks;
	// cluster-only tasks are registered only with a shared remote database.
	if len(s.tasks) != 35 {
		t.Fatalf("len(tasks) = %d, want 35", len(s.tasks))
	}

	critical := map[string]bool{
		"session_cleanup":                true,
		"token_cleanup":                  true,
		"log_rotation":                   true,
		"healthcheck_self":               true,
		"health_probe":                   true,
		"database_check":                 true,
		"tor_health":                     true,
		"ssl_renewal":                    true,
		"security_cleanup":               true,
		"cookie_key_rotation":            true,
		"ip_block_cleanup":               true,
		"privacy_request_cleanup":        true,
		"organization_retention_cleanup": true,
		"privacy_request_worker":         true,
		"public_ip_refresh":              true,
		"csrf_secret_rotation":           true,
		"custom_domain_ssl_renewal":      true,
	}
	byID := map[string]*task{}
	for _, tk := range s.tasks {
		byID[tk.id] = tk
	}
	for id := range critical {
		if _, ok := byID[id]; !ok {
			t.Errorf("critical task %q was not registered", id)
		}
	}
	if task := byID["cookie_key_rotation"]; task.taskType != "global" || task.schedule != "20 3 * * *" || !task.enabled {
		t.Fatalf("cookie_key_rotation = type %q schedule %q enabled %t, want global at 20 3 daily and enabled", task.taskType, task.schedule, task.enabled)
	}
	if databaseCheck := byID["database_check"]; databaseCheck != nil {
		if databaseCheck.schedule != "@every 1m" || databaseCheck.taskType != "local" || !databaseCheck.enabled {
			t.Errorf("database_check = schedule %q, type %q, enabled %t; want @every 1m, local, enabled", databaseCheck.schedule, databaseCheck.taskType, databaseCheck.enabled)
		}
	}
	for _, id := range []string{"cluster_heartbeat", "cluster_prune"} {
		if _, ok := byID[id]; ok {
			t.Errorf("cluster-only task %q registered in standalone mode", id)
		}
	}

	// Global vs local classification per "Cluster Mode Task Distribution".
	wantGlobal := map[string]bool{
		"backup_daily": true, "backup_hourly": true, "ssl_renewal": true,
		"geoip_update": true, "blocklist_update": true, "cve_update": true,
		"update_check": true, "domain_verification": true, "custom_domain_ssl_renewal": true,
		"public_ip_refresh":              true,
		"keyserver_retry":                true,
		"privacy_request_cleanup":        true,
		"organization_retention_cleanup": true,
		"privacy_request_worker":         true,
		"federation_sync":                true, "billing_reconciliation": true, "billing_renewals": true,
		"billing_webhook_retry":   true,
		"billing_provider_health": true, "billing_usage_hourly": true,
		"billing_manual_renewal_notices": true, "billing_subscription_notices": true,
		"billing_usage_periods": true,
		"csrf_secret_rotation":  true,
		"security_cleanup":      true,
		"cookie_key_rotation":   true,
	}
	for id, tk := range byID {
		if wantGlobal[id] && tk.taskType != "global" {
			t.Errorf("task %q taskType = %q, want global", id, tk.taskType)
		}
		if !wantGlobal[id] && tk.taskType != "local" {
			t.Errorf("task %q taskType = %q, want local", id, tk.taskType)
		}
	}
}

func TestSAMLRotationTaskIsGlobalDailyAndNonSkippable(t *testing.T) {
	s := newTestScheduler(t)
	s.SetSAMLRotation(func(context.Context) error { return nil })
	s.addTasks()

	var rotation *task
	for _, scheduled := range s.tasks {
		if scheduled.id == "saml_cert_rotation" {
			rotation = scheduled
			break
		}
	}
	if rotation == nil {
		t.Fatal("saml_cert_rotation task was not registered")
	}
	if rotation.taskType != "global" || rotation.schedule != "30 3 * * *" || !rotation.enabled {
		t.Fatalf("SAML rotation task = type %q schedule %q enabled %t; want global daily at 03:30 and enabled", rotation.taskType, rotation.schedule, rotation.enabled)
	}
	if !nonSkippableTasks[rotation.id] {
		t.Fatal("SAML rotation task can be disabled")
	}
}

func TestClusterTasksRegisterOnlyWithSharedDatabase(t *testing.T) {
	s := newTestScheduler(t)
	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	t.Cleanup(func() { _ = cache.Close() })
	clusterStore := store.NewTestClusterStoreFromStore(s.store, "postgres", "redis", cache)
	s.store = clusterStore
	s.clusterService = service.NewClusterService(clusterStore)
	s.cfg.Tasks = config.SchedulerTasksConfig{}
	s.cfg.Tasks["cluster_prune"] = config.SchedulerTaskConfig{Schedule: "@every 10m", Enabled: false}
	s.addTasks()
	byID := make(map[string]*task, len(s.tasks))
	for _, task := range s.tasks {
		byID[task.id] = task
	}
	for id, schedule := range map[string]string{"cluster_heartbeat": "@every 30s", "cluster_prune": "@every 1m"} {
		task, ok := byID[id]
		if !ok {
			t.Fatalf("cluster task %q was not registered", id)
		}
		if task.schedule != schedule || !task.enabled {
			t.Errorf("cluster task %q = schedule %q enabled %t", id, task.schedule, task.enabled)
		}
	}
	if byID["cluster_prune"].taskType != "global" {
		t.Errorf("cluster_prune type = %q, want global", byID["cluster_prune"].taskType)
	}
}

func TestPrivacyRequestCleanupTaskUsesScheduledHandler(t *testing.T) {
	s := newTestScheduler(t)
	var calls atomic.Int32
	s.SetPrivacyRequestCleanup(func(context.Context) error {
		calls.Add(1)
		return nil
	})
	s.addTasks()
	for _, task := range s.tasks {
		if task.id != "privacy_request_cleanup" {
			continue
		}
		if task.schedule != "45 3 * * *" || task.taskType != "global" || !task.enabled {
			t.Fatalf("privacy cleanup task = schedule %q, type %q, enabled %t", task.schedule, task.taskType, task.enabled)
		}
		if err := task.fn(context.Background()); err != nil {
			t.Fatalf("privacy cleanup task: %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("cleanup handler called %d times, want 1", calls.Load())
		}
		return
	}
	t.Fatal("privacy_request_cleanup task not registered")
}

func TestHealthProbeTaskRefreshesCachedHealth(t *testing.T) {
	s := newTestScheduler(t)
	var calls atomic.Int32
	s.SetHealthProbe(func(context.Context) error {
		calls.Add(1)
		return nil
	})
	s.addTasks()
	for _, task := range s.tasks {
		if task.id != "health_probe" {
			continue
		}
		if task.schedule != "@every 30s" || task.taskType != "local" || !task.enabled {
			t.Fatalf("health probe task = schedule %q, type %q, enabled %t", task.schedule, task.taskType, task.enabled)
		}
		if err := task.fn(context.Background()); err != nil {
			t.Fatalf("health probe task: %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("health probe called %d times, want 1", calls.Load())
		}
		return
	}
	t.Fatal("health_probe task not registered")
}

func TestDatabaseCheckTaskProbesAndReportsHandleFailures(t *testing.T) {
	s := newTestScheduler(t)
	s.addTasks()
	for _, scheduled := range s.tasks {
		if scheduled.id != "database_check" {
			continue
		}
		if err := scheduled.fn(context.Background()); err != nil {
			t.Fatalf("database_check on healthy store: %v", err)
		}
		if err := s.store.ServerDB.Close(); err != nil {
			t.Fatalf("close database handle: %v", err)
		}
		if err := scheduled.fn(context.Background()); err == nil {
			t.Fatal("database_check succeeded after its handle was closed")
		}
		return
	}
	t.Fatal("database_check task not registered")
}

func TestCookieKeyRotationTaskRotatesSigningKey(t *testing.T) {
	s := newTestScheduler(t)
	s.addTasks()
	ctx := context.Background()
	if err := s.store.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	initial, _, err := s.store.CookieSigningSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.ServerDB.ExecContext(ctx, `UPDATE app_secrets SET updated_at=? WHERE name='cookie_signing_key'`, time.Now().UTC().Add(-91*24*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	var rotate *task
	for _, candidate := range s.tasks {
		if candidate.id == "cookie_key_rotation" {
			rotate = candidate
			break
		}
	}
	if rotate == nil {
		t.Fatal("cookie_key_rotation task not registered")
	}
	if err := rotate.fn(ctx); err != nil {
		t.Fatal(err)
	}
	current, previous, err := s.store.CookieSigningSecrets(ctx)
	if err != nil || len(previous) != len(initial) || string(current) == string(initial) {
		t.Fatalf("security cleanup cookie key rotation currentChanged=%v previousRetained=%v err=%v", string(current) != string(initial), len(previous) == len(initial), err)
	}
}

func TestPrivacyRequestWorkerTaskUsesScheduledHandler(t *testing.T) {
	s := newTestScheduler(t)
	var calls atomic.Int32
	s.SetPrivacyRequestWorker(func(context.Context) error {
		calls.Add(1)
		return nil
	})
	s.addTasks()
	for _, task := range s.tasks {
		if task.id != "privacy_request_worker" {
			continue
		}
		if task.schedule != "@every 1m" || task.taskType != "global" || !task.enabled || task.maxRetryDelay != 24*time.Hour {
			t.Fatalf("privacy worker task = schedule %q, type %q, enabled %t, max retry delay %s", task.schedule, task.taskType, task.enabled, task.maxRetryDelay)
		}
		if err := task.fn(context.Background()); err != nil {
			t.Fatalf("privacy worker task: %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("worker handler called %d times, want 1", calls.Load())
		}
		return
	}
	t.Fatal("privacy_request_worker task not registered")
}

func TestTaskConfigControlsRetryTimeoutAndSchedule(t *testing.T) {
	s := newTestScheduler(t)
	s.cfg.Tasks = config.DefaultConfig().Server.Scheduler.Tasks
	s.cfg.Tasks["blocklist_update"] = config.SchedulerTaskConfig{
		Schedule:    "@every 7m",
		Enabled:     true,
		RetryOnFail: true,
		RetryDelay:  "1h",
		Timeout:     "2h",
	}
	s.addTasks()
	for _, task := range s.tasks {
		if task.id != "blocklist_update" {
			continue
		}
		if task.schedule != "@every 7m" || !task.enabled || task.maxRetries != 3 || task.retryDelay != time.Hour || task.timeout != 2*time.Hour {
			t.Fatalf("configured task = schedule %q enabled %t retries %d delay %s timeout %s", task.schedule, task.enabled, task.maxRetries, task.retryDelay, task.timeout)
		}
		return
	}
	t.Fatal("blocklist_update task not registered")
}

func TestVerifyDomainsNoopWhenServiceUnset(t *testing.T) {
	s := newTestScheduler(t)
	// No SetDomainService call — the task must be a safe no-op.
	if err := s.verifyDomains(context.Background()); err != nil {
		t.Fatalf("verifyDomains with nil service: %v", err)
	}
}

func TestVerifyDomainsCleansExpiredPending(t *testing.T) {
	st := newTestStore(t)
	s := New(st, "", "", "", "", "1.0.0", nil, config.SecurityConfig{}, false, config.BackupRetentionConfig{}, testConfig())

	ds := service.NewDomainService(st, config.CustomDomainsConfig{VerificationTTL: 3600})
	s.SetDomainService(ds)

	ctx := context.Background()
	old := time.Now().Add(-2 * time.Hour)
	if _, err := st.UsersDB.ExecContext(ctx,
		`INSERT INTO custom_domains (owner_type, owner_id, domain, verification_status, verification_token, status, created_at, updated_at)
		 VALUES ('user', 1, 'stale.invalid', 'pending', 'tok', 'pending', ?, ?)`,
		old, old,
	); err != nil {
		t.Fatalf("insert stale domain: %v", err)
	}

	if err := s.verifyDomains(ctx); err != nil {
		t.Fatalf("verifyDomains: %v", err)
	}

	var n int
	if err := st.UsersDB.QueryRow("SELECT COUNT(*) FROM custom_domains WHERE domain = 'stale.invalid'").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Fatalf("expected stale unverified domain to be cleaned up, still present (%d)", n)
	}
}

func TestAddTasksKeepsCriticalTasksWithInvalidConfiguredSchedules(t *testing.T) {
	// Critical tasks remain registered with their default schedules when
	// configured schedules are invalid; invalid optional tasks are skipped.
	s := newTestScheduler(t)
	cfg := testConfig()
	cfg.SessionCleanupCron = "garbage"
	cfg.TokenCleanupCron = "garbage"
	cfg.ExpireURLsCron = "garbage"
	cfg.LogRotationCron = "garbage"
	cfg.BackupCron = "garbage"
	cfg.BackupHourlyCron = "garbage"
	cfg.SSLRenewalCron = "garbage"
	cfg.GeoIPUpdateCron = "garbage"
	cfg.BlocklistUpdateCron = "garbage"
	cfg.CVEUpdateCron = "garbage"
	cfg.UpdateCheckCron = "garbage"
	cfg.HealthcheckCron = "garbage"
	cfg.TorHealthCron = "garbage"
	cfg.ClusterHeartbeatCron = "garbage"
	cfg.DomainVerificationCron = "garbage"
	s.cfg = cfg

	s.addTasks()
	got := make(map[string]bool, len(s.tasks))
	for _, task := range s.tasks {
		got[task.id] = true
	}
	for _, id := range []string{"session_cleanup", "token_cleanup", "security_cleanup", "ip_block_cleanup", "log_rotation", "ssl_renewal", "healthcheck_self", "health_probe", "database_check", "tor_health", "custom_domain_ssl_renewal"} {
		if !got[id] {
			t.Errorf("critical task %q was skipped", id)
		}
	}
	for _, id := range []string{"expire_urls", "backup_daily", "geoip_update", "blocklist_update", "cve_update", "update_check", "domain_verification"} {
		if got[id] {
			t.Errorf("optional task %q was registered with an invalid schedule", id)
		}
	}
}

func TestAddTasksRerunReplacesPreviousTaskList(t *testing.T) {
	// addTasks is called again on every Start(); it must reset s.tasks
	// rather than append duplicates.
	s := newTestScheduler(t)
	s.addTasks()
	first := len(s.tasks)
	s.addTasks()
	if len(s.tasks) != first {
		t.Fatalf("second addTasks() call left %d tasks, want %d (no duplicates)", len(s.tasks), first)
	}
}

func newRegisteredTask(t *testing.T, s *Scheduler, id, taskType, schedule string, fn func(context.Context) error) *task {
	t.Helper()
	cs, err := parseCronSchedule(schedule)
	if err != nil {
		t.Fatalf("parseCronSchedule(%q): %v", schedule, err)
	}
	return &task{id: id, name: id, taskType: taskType, schedule: schedule, cron: cs, enabled: true, fn: fn}
}

func schedulerTaskRow(t *testing.T, s *Scheduler, id string) (nextRun, lastRun, runCount, failCount int64, lastStatus string) {
	t.Helper()
	row := s.store.ServerDB.QueryRow(
		`SELECT next_run, COALESCE(last_run,0), run_count, fail_count, COALESCE(last_status,'') FROM scheduler_tasks WHERE id=?`, id)
	if err := row.Scan(&nextRun, &lastRun, &runCount, &failCount, &lastStatus); err != nil {
		t.Fatalf("scheduler_tasks row for %q: %v", id, err)
	}
	return
}

func TestLoadOrInitTaskStateNewTaskInsertsRow(t *testing.T) {
	s := newTestScheduler(t)
	tk := newRegisteredTask(t, s, "t1", "local", "@every 15m", func(context.Context) error { return nil })

	now := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	s.loadOrInitTaskState(tk, now)

	wantNext := now.Add(15 * time.Minute)
	if !tk.nextRun.Equal(wantNext) {
		t.Errorf("tk.nextRun = %v, want %v", tk.nextRun, wantNext)
	}
	nextRun, _, runCount, failCount, _ := schedulerTaskRow(t, s, "t1")
	if nextRun != wantNext.Unix() {
		t.Errorf("stored next_run = %d, want %d", nextRun, wantNext.Unix())
	}
	if runCount != 0 || failCount != 0 {
		t.Errorf("run_count=%d fail_count=%d, want 0/0 for a brand-new task", runCount, failCount)
	}
}

func TestLoadOrInitTaskStateNotYetDueKeepsStoredNextRun(t *testing.T) {
	s := newTestScheduler(t)
	tk := newRegisteredTask(t, s, "t2", "local", "@every 15m", func(context.Context) error { return nil })

	now := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	s.loadOrInitTaskState(tk, now) // insert

	// Reload from "5 minutes later" — stored next_run is still in the future.
	later := now.Add(5 * time.Minute)
	s.loadOrInitTaskState(tk, later)
	wantNext := now.Add(15 * time.Minute)
	if !tk.nextRun.Equal(wantNext) {
		t.Errorf("tk.nextRun = %v, want unchanged %v", tk.nextRun, wantNext)
	}
}

func TestLoadOrInitTaskStateCatchUpWithinWindowRunsImmediately(t *testing.T) {
	s := newTestScheduler(t)
	s.catchUpWindow = time.Hour
	tk := newRegisteredTask(t, s, "t3", "local", "@every 15m", func(context.Context) error { return nil })

	base := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	s.loadOrInitTaskState(tk, base) // next_run = base+15m

	// 30 minutes after the missed run, still inside the 1h catch-up window.
	missedAt := base.Add(15 * time.Minute)
	now := missedAt.Add(30 * time.Minute)
	s.loadOrInitTaskState(tk, now)
	if !tk.nextRun.Equal(now) {
		t.Errorf("tk.nextRun = %v, want %v (immediate catch-up)", tk.nextRun, now)
	}
}

func TestLoadOrInitTaskStateCatchUpExactBoundaryRunsImmediately(t *testing.T) {
	// Boundary: overdue == catchUpWindow exactly. The production code uses
	// `overdue <= s.catchUpWindow`, so exactly-at-the-boundary must still
	// catch up rather than skip.
	s := newTestScheduler(t)
	s.catchUpWindow = time.Hour
	tk := newRegisteredTask(t, s, "t4", "local", "@every 15m", func(context.Context) error { return nil })

	base := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	s.loadOrInitTaskState(tk, base) // next_run = base+15m
	missedAt := base.Add(15 * time.Minute)
	now := missedAt.Add(time.Hour) // overdue == exactly 1h == catchUpWindow

	s.loadOrInitTaskState(tk, now)
	if !tk.nextRun.Equal(now) {
		t.Errorf("tk.nextRun = %v, want %v (exact-boundary catch-up)", tk.nextRun, now)
	}
}

func TestLoadOrInitTaskStateOutsideWindowSkipsAndReschedules(t *testing.T) {
	s := newTestScheduler(t)
	s.catchUpWindow = time.Hour
	tk := newRegisteredTask(t, s, "t5", "local", "@every 15m", func(context.Context) error { return nil })

	base := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	s.loadOrInitTaskState(tk, base) // next_run = base+15m
	missedAt := base.Add(15 * time.Minute)
	now := missedAt.Add(time.Hour + time.Second) // just past the catch-up window

	s.loadOrInitTaskState(tk, now)
	wantNext := now.Add(15 * time.Minute) // @every 15m computed fresh from now
	if !tk.nextRun.Equal(wantNext) {
		t.Errorf("tk.nextRun = %v, want %v (skipped, rescheduled from now)", tk.nextRun, wantNext)
	}
	nextRun, _, _, _, _ := schedulerTaskRow(t, s, "t5")
	if nextRun != wantNext.Unix() {
		t.Errorf("stored next_run = %d, want %d", nextRun, wantNext.Unix())
	}
}

func TestLoadOrInitTaskStateSyncsConfigOnExistingRow(t *testing.T) {
	// On reload, name/type/schedule are synced from the (possibly-changed)
	// config, but the enabled bit is authoritative from server.db so admin
	// panel toggles (SetTaskEnabled) survive a restart per AI.md PART 19
	// ("Persistent State"). Config's enabled value must NOT clobber a stored
	// admin toggle on an existing row.
	s := newTestScheduler(t)
	tk := newRegisteredTask(t, s, "t6", "local", "@every 15m", func(context.Context) error { return nil })
	now := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	s.loadOrInitTaskState(tk, now) // inserts row, enabled seeded from config (true)

	// Simulate an admin disable persisted to server.db.
	if _, err := s.store.ServerDB.Exec(`UPDATE scheduler_tasks SET enabled=0 WHERE id=?`, "t6"); err != nil {
		t.Fatalf("seed admin disable: %v", err)
	}

	// Reload with a renamed task whose config-level enabled is true.
	tk.name = "Renamed Task"
	tk.enabled = true
	s.loadOrInitTaskState(tk, now)

	var name string
	var enabled int
	row := s.store.ServerDB.QueryRow(`SELECT name, enabled FROM scheduler_tasks WHERE id=?`, "t6")
	if err := row.Scan(&name, &enabled); err != nil {
		t.Fatalf("query: %v", err)
	}
	// name is synced from config...
	if name != "Renamed Task" {
		t.Errorf("name=%q, want %q (config sync)", name, "Renamed Task")
	}
	// ...but the admin-disabled bit is preserved (DB authoritative), not
	// overwritten by the config's enabled=true.
	if enabled != 0 {
		t.Errorf("enabled=%d, want 0 (stored admin toggle must survive reload)", enabled)
	}
	// The in-memory flag reflects the stored value after reload.
	if tk.enabled {
		t.Error("in-memory enabled should be false after reload from a disabled row")
	}
}

func TestLoadOrInitTaskStateForcesNonSkippableEnabled(t *testing.T) {
	// A non-skippable critical task is always forced enabled on reload even if
	// its row was somehow persisted disabled — these tasks cannot be turned off
	// (AI.md PART 19). session_cleanup is one of them.
	s := newTestScheduler(t)
	tk := newRegisteredTask(t, s, "session_cleanup", "local", "@every 15m", func(context.Context) error { return nil })
	now := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	s.loadOrInitTaskState(tk, now)

	if _, err := s.store.ServerDB.Exec(`UPDATE scheduler_tasks SET enabled=0 WHERE id=?`, "session_cleanup"); err != nil {
		t.Fatalf("seed disable: %v", err)
	}
	tk.enabled = false
	s.loadOrInitTaskState(tk, now)

	if !tk.enabled {
		t.Error("session_cleanup must be forced enabled on reload")
	}
	var enabled int
	if err := s.store.ServerDB.QueryRow(`SELECT enabled FROM scheduler_tasks WHERE id=?`, "session_cleanup").Scan(&enabled); err != nil {
		t.Fatalf("query: %v", err)
	}
	if enabled != 1 {
		t.Errorf("persisted enabled=%d, want 1 (non-skippable forced on)", enabled)
	}
}

func TestRunTaskSuccessRecordsHistoryAndResetsAttempt(t *testing.T) {
	s := newTestScheduler(t)
	tk := newRegisteredTask(t, s, "ok-task", "local", "@every 15m", func(context.Context) error { return nil })
	tk.attempt = 2 // simulate prior failures — must reset to 0 on success
	now := time.Now()
	s.loadOrInitTaskState(tk, now)

	s.runTask(tk)

	if tk.attempt != 0 {
		t.Errorf("attempt = %d, want 0 after a successful run", tk.attempt)
	}
	if tk.running {
		t.Error("running = true after runTask returned, want false")
	}
	nextRun, lastRun, runCount, failCount, lastStatus := schedulerTaskRow(t, s, "ok-task")
	if lastStatus != "success" {
		t.Errorf("last_status = %q, want success", lastStatus)
	}
	if runCount != 1 || failCount != 0 {
		t.Errorf("run_count=%d fail_count=%d, want 1/0", runCount, failCount)
	}
	if lastRun == 0 {
		t.Error("last_run was not recorded")
	}
	if nextRun <= lastRun {
		t.Errorf("next_run (%d) should be after last_run (%d)", nextRun, lastRun)
	}

	var histCount int
	if err := s.store.ServerDB.QueryRow(`SELECT COUNT(*) FROM scheduler_history WHERE task_id=?`, "ok-task").Scan(&histCount); err != nil {
		t.Fatalf("query history: %v", err)
	}
	if histCount != 1 {
		t.Errorf("scheduler_history rows = %d, want 1", histCount)
	}
}

func TestRunTaskFailureRetriesWithExponentialBackoff(t *testing.T) {
	s := newTestScheduler(t)
	wantErr := errors.New("boom")
	tk := newRegisteredTask(t, s, "retry-task", "local", "0 3 * * *", func(context.Context) error { return wantErr })
	tk.maxRetries = 3
	tk.retryDelay = time.Second
	now := time.Now()
	s.loadOrInitTaskState(tk, now)

	// Attempt 1: backoff == retryDelay (1s).
	before := time.Now()
	s.runTask(tk)
	if tk.attempt != 1 {
		t.Fatalf("attempt = %d, want 1", tk.attempt)
	}
	gotBackoff := tk.nextRun.Sub(before)
	if gotBackoff < 900*time.Millisecond || gotBackoff > 2*time.Second {
		t.Errorf("attempt 1 backoff ~= %v, want ~1s", gotBackoff)
	}

	// Attempt 2: backoff == retryDelay*2 (2s).
	before = time.Now()
	s.runTask(tk)
	if tk.attempt != 2 {
		t.Fatalf("attempt = %d, want 2", tk.attempt)
	}
	gotBackoff = tk.nextRun.Sub(before)
	if gotBackoff < 1800*time.Millisecond || gotBackoff > 3*time.Second {
		t.Errorf("attempt 2 backoff ~= %v, want ~2s", gotBackoff)
	}

	_, _, runCount, failCount, lastStatus := schedulerTaskRow(t, s, "retry-task")
	if lastStatus != "failed" {
		t.Errorf("last_status = %q, want failed", lastStatus)
	}
	if runCount != 0 || failCount != 2 {
		t.Errorf("run_count=%d fail_count=%d, want 0/2", runCount, failCount)
	}
}

func TestRunTaskGivesUpAfterMaxRetriesAndReschedulesByCron(t *testing.T) {
	s := newTestScheduler(t)
	tk := newRegisteredTask(t, s, "give-up-task", "local", "0 3 * * *", func(context.Context) error { return errors.New("boom") })
	tk.maxRetries = 1
	tk.retryDelay = time.Millisecond
	now := time.Now()
	s.loadOrInitTaskState(tk, now)

	s.runTask(tk) // attempt 1 == maxRetries → still retries once
	s.runTask(tk) // attempt 2 > maxRetries → gives up, falls back to cron schedule

	if tk.attempt != 2 {
		t.Fatalf("attempt = %d, want 2", tk.attempt)
	}
	wantNext := tk.cron.Next(tk.nextRun.Add(-25*time.Hour), time.UTC) // sanity: nextRun must be a real cron occurrence
	_ = wantNext
	if tk.nextRun.Hour() != 3 || tk.nextRun.Minute() != 0 {
		t.Errorf("nextRun = %v, want the next 03:00 cron occurrence after giving up", tk.nextRun)
	}
}

func TestRunTaskZeroMaxRetriesGivesUpImmediately(t *testing.T) {
	// Boundary: a noRetry() task (maxRetries=0) must not retry at all —
	// t.attempt (1) > t.maxRetries (0) is true on the very first failure.
	s := newTestScheduler(t)
	tk := newRegisteredTask(t, s, "no-retry-task", "local", "0 3 * * *", func(context.Context) error { return errors.New("boom") })
	tk.maxRetries = 0
	now := time.Now()
	s.loadOrInitTaskState(tk, now)

	s.runTask(tk)
	if tk.attempt != 1 {
		t.Fatalf("attempt = %d, want 1", tk.attempt)
	}
	if tk.nextRun.Hour() != 3 || tk.nextRun.Minute() != 0 {
		t.Errorf("nextRun = %v, want next 03:00 cron occurrence (no retry attempted)", tk.nextRun)
	}
}

func TestRunTaskZeroRegisteredTasksTickIsNoop(t *testing.T) {
	// Boundary: an empty task list must not panic tick().
	s := newTestScheduler(t)
	s.tasks = nil
	s.tick() // must not panic
}

func TestRunTaskIdempotentRepeatedRuns(t *testing.T) {
	// Running the same task twice in a row (e.g. after a crash-recovery
	// restart re-queues it) must be safe: history accumulates, counters
	// increment, no duplicate-row conflicts.
	s := newTestScheduler(t)
	var calls int32
	tk := newRegisteredTask(t, s, "idempotent-task", "local", "@every 15m", func(context.Context) error {
		atomic.AddInt32(&calls, 1)
		return nil
	})
	now := time.Now()
	s.loadOrInitTaskState(tk, now)

	s.runTask(tk)
	s.runTask(tk)

	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("fn called %d times, want 2", calls)
	}
	_, _, runCount, failCount, _ := schedulerTaskRow(t, s, "idempotent-task")
	if runCount != 2 || failCount != 0 {
		t.Errorf("run_count=%d fail_count=%d, want 2/0", runCount, failCount)
	}
	var histCount int
	if err := s.store.ServerDB.QueryRow(`SELECT COUNT(*) FROM scheduler_history WHERE task_id=?`, "idempotent-task").Scan(&histCount); err != nil {
		t.Fatalf("query history: %v", err)
	}
	if histCount != 2 {
		t.Errorf("scheduler_history rows = %d, want 2", histCount)
	}
}

func TestAcquireLockSucceedsWhenUnlocked(t *testing.T) {
	s := newTestScheduler(t)
	tk := newRegisteredTask(t, s, "lock-task", "global", "0 3 * * *", func(context.Context) error { return nil })
	s.loadOrInitTaskState(tk, time.Now())

	if !s.acquireLock(tk) {
		t.Fatal("acquireLock() = false, want true on an unlocked row")
	}
}

func TestAcquireLockFailsWhenHeldByAnotherLiveNode(t *testing.T) {
	s := newTestScheduler(t)
	tk := newRegisteredTask(t, s, "lock-task2", "global", "0 3 * * *", func(context.Context) error { return nil })
	s.loadOrInitTaskState(tk, time.Now())

	_, err := s.store.ServerDB.Exec(`UPDATE scheduler_tasks SET locked_by=?, locked_at=? WHERE id=?`,
		"other-node-123", time.Now().Unix(), tk.id)
	if err != nil {
		t.Fatalf("seed lock: %v", err)
	}

	if s.acquireLock(tk) {
		t.Fatal("acquireLock() = true, want false — lock is held by a live node")
	}
}

func TestAcquireLockReclaimsStaleLockAfterCrash(t *testing.T) {
	// The default 1-hour task timeout yields a 2-hour lease; a task without
	// explicit configuration still uses the 10-minute minimum lease.
	s := newTestScheduler(t)
	tk := newRegisteredTask(t, s, "lock-task3", "global", "0 3 * * *", func(context.Context) error { return nil })
	s.loadOrInitTaskState(tk, time.Now())

	staleAt := time.Now().Add(-11 * time.Minute).Unix()
	_, err := s.store.ServerDB.Exec(`UPDATE scheduler_tasks SET locked_by=?, locked_at=? WHERE id=?`,
		"dead-node", staleAt, tk.id)
	if err != nil {
		t.Fatalf("seed stale lock: %v", err)
	}

	if !s.acquireLock(tk) {
		t.Fatal("acquireLock() = false, want true — a lock older than the minimum lease must be reclaimable")
	}
	var lockedBy string
	if err := s.store.ServerDB.QueryRow(`SELECT locked_by FROM scheduler_tasks WHERE id=?`, tk.id).Scan(&lockedBy); err != nil {
		t.Fatalf("query: %v", err)
	}
	if lockedBy != s.nodeID {
		t.Errorf("locked_by = %q, want this node's id %q", lockedBy, s.nodeID)
	}
}

func TestReleaseLockOnlyReleasesOwnLock(t *testing.T) {
	s := newTestScheduler(t)
	tk := newRegisteredTask(t, s, "lock-task4", "global", "0 3 * * *", func(context.Context) error { return nil })
	s.loadOrInitTaskState(tk, time.Now())

	_, err := s.store.ServerDB.Exec(`UPDATE scheduler_tasks SET locked_by=?, locked_at=? WHERE id=?`,
		"other-node", time.Now().Unix(), tk.id)
	if err != nil {
		t.Fatalf("seed lock: %v", err)
	}

	// s owns node ID s.nodeID, not "other-node" — releaseLock must be a no-op.
	s.releaseLock(tk)

	var lockedBy string
	if err := s.store.ServerDB.QueryRow(`SELECT locked_by FROM scheduler_tasks WHERE id=?`, tk.id).Scan(&lockedBy); err != nil {
		t.Fatalf("query: %v", err)
	}
	if lockedBy != "other-node" {
		t.Errorf("locked_by = %q, want unchanged %q", lockedBy, "other-node")
	}
}

func TestRunTaskGlobalSkipsWhenLockHeldElsewhere(t *testing.T) {
	s := newTestScheduler(t)
	var calls int32
	tk := newRegisteredTask(t, s, "global-locked", "global", "0 3 * * *", func(context.Context) error {
		atomic.AddInt32(&calls, 1)
		return nil
	})
	s.loadOrInitTaskState(tk, time.Now())

	_, err := s.store.ServerDB.Exec(`UPDATE scheduler_tasks SET locked_by=?, locked_at=? WHERE id=?`,
		"other-live-node", time.Now().Unix(), tk.id)
	if err != nil {
		t.Fatalf("seed lock: %v", err)
	}

	s.runTask(tk)

	if atomic.LoadInt32(&calls) != 0 {
		t.Errorf("fn was called %d time(s), want 0 — a locked global task must not run", calls)
	}
	// No history row should have been written for a skipped run.
	var histCount int
	if err := s.store.ServerDB.QueryRow(`SELECT COUNT(*) FROM scheduler_history WHERE task_id=?`, "global-locked").Scan(&histCount); err != nil {
		t.Fatalf("query history: %v", err)
	}
	if histCount != 0 {
		t.Errorf("scheduler_history rows = %d, want 0 for a lock-skipped run", histCount)
	}
}

// TestConcurrentGlobalTaskLockOnlyOneNodeWins is a real concurrency test:
// two Scheduler instances representing two cluster nodes share the same
// on-disk store and race to acquire the same global task's lock. Per AI.md
// PART 19 "NEVER let more than one cluster node run a Global Task
// simultaneously", exactly one of them must win.
func TestConcurrentGlobalTaskLockOnlyOneNodeWins(t *testing.T) {
	st := newTestStore(t)
	nodeA := New(st, "", "", "", "", "1.0.0", nil, config.SecurityConfig{}, false, config.BackupRetentionConfig{}, testConfig())
	nodeB := New(st, "", "", "", "", "1.0.0", nil, config.SecurityConfig{}, false, config.BackupRetentionConfig{}, testConfig())
	nodeA.nodeID = "node-a"
	nodeB.nodeID = "node-b"

	cs, err := parseCronSchedule("0 3 * * *")
	if err != nil {
		t.Fatalf("parseCronSchedule: %v", err)
	}
	if _, err := nodeA.store.ServerDB.Exec(`INSERT INTO scheduler_tasks (id, name, task_type, enabled, schedule, next_run, run_count, fail_count) VALUES (?,?,?,?,?,?,0,0)`,
		"shared-global-task", "Shared", "global", 1, "0 3 * * *", time.Now().Unix()); err != nil {
		t.Fatalf("insert shared scheduler task: %v", err)
	}

	tkA := &task{id: "shared-global-task", name: "Shared", taskType: "global", schedule: "0 3 * * *", cron: cs, enabled: true, fn: func(context.Context) error { return nil }}
	tkB := &task{id: "shared-global-task", name: "Shared", taskType: "global", schedule: "0 3 * * *", cron: cs, enabled: true, fn: func(context.Context) error { return nil }}

	var wg sync.WaitGroup
	results := make([]bool, 2)
	wg.Add(2)
	go func() { defer wg.Done(); results[0] = nodeA.acquireLock(tkA) }()
	go func() { defer wg.Done(); results[1] = nodeB.acquireLock(tkB) }()
	wg.Wait()

	if results[0] == results[1] {
		t.Fatalf("acquireLock results = %v, %v — exactly one node must win, not zero or both", results[0], results[1])
	}
}

func TestCleanupTokensRemovesOnlyExpired(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if _, err := s.store.UsersDB.ExecContext(ctx,
		`INSERT INTO api_tokens (user_id, user_type, token_hash, expires_at) VALUES (1,'admin','h1',?)`, now.Add(-time.Hour)); err != nil {
		t.Fatalf("seed expired token: %v", err)
	}
	if _, err := s.store.UsersDB.ExecContext(ctx,
		`INSERT INTO api_tokens (user_id, user_type, token_hash, expires_at) VALUES (1,'admin','h2',?)`, now.Add(time.Hour)); err != nil {
		t.Fatalf("seed valid token: %v", err)
	}
	if _, err := s.store.UsersDB.ExecContext(ctx,
		`INSERT INTO api_tokens (user_id, user_type, token_hash) VALUES (1,'admin','h3')`); err != nil {
		t.Fatalf("seed no-expiry token: %v", err)
	}

	if err := s.cleanupTokens(ctx); err != nil {
		t.Fatalf("cleanupTokens: %v", err)
	}

	var remaining int
	if err := s.store.UsersDB.QueryRow(`SELECT COUNT(*) FROM api_tokens`).Scan(&remaining); err != nil {
		t.Fatalf("query: %v", err)
	}
	if remaining != 2 {
		t.Errorf("remaining tokens = %d, want 2 (valid + no-expiry kept, expired removed)", remaining)
	}
}

func TestCleanupSessionsRemovesFromBothTables(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	now := time.Now().Unix()

	if _, err := s.store.ServerDB.ExecContext(ctx,
		`INSERT INTO admin_sessions (id, admin_id, expires_at) VALUES ('a1',1,?)`, now-100); err != nil {
		t.Fatalf("seed admin session: %v", err)
	}
	if _, err := s.store.ServerDB.ExecContext(ctx,
		`INSERT INTO admin_sessions (id, admin_id, expires_at) VALUES ('a2',1,?)`, now+3600); err != nil {
		t.Fatalf("seed admin session: %v", err)
	}
	if _, err := s.store.UsersDB.ExecContext(ctx,
		`INSERT INTO user_sessions (id, user_id, expires_at) VALUES ('u1',1,?)`, now-100); err != nil {
		t.Fatalf("seed user session: %v", err)
	}

	if err := s.cleanupSessions(ctx); err != nil {
		t.Fatalf("cleanupSessions: %v", err)
	}

	var adminCount, userCount int
	if err := s.store.ServerDB.QueryRow(`SELECT COUNT(*) FROM admin_sessions`).Scan(&adminCount); err != nil {
		t.Fatalf("query: %v", err)
	}
	if err := s.store.UsersDB.QueryRow(`SELECT COUNT(*) FROM user_sessions`).Scan(&userCount); err != nil {
		t.Fatalf("query: %v", err)
	}
	if adminCount != 1 {
		t.Errorf("admin_sessions remaining = %d, want 1", adminCount)
	}
	if userCount != 0 {
		t.Errorf("user_sessions remaining = %d, want 0", userCount)
	}
}

func TestExpireURLsRemovesOnlyExpired(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if _, err := s.store.UsersDB.ExecContext(ctx,
		`INSERT INTO urls (short_code, long_url, expires_at) VALUES ('exp','https://a.invalid',?)`, now.Add(-time.Hour)); err != nil {
		t.Fatalf("seed expired url: %v", err)
	}
	if _, err := s.store.UsersDB.ExecContext(ctx,
		`INSERT INTO urls (short_code, long_url, expires_at) VALUES ('ok','https://b.invalid',?)`, now.Add(time.Hour)); err != nil {
		t.Fatalf("seed valid url: %v", err)
	}
	if _, err := s.store.UsersDB.ExecContext(ctx,
		`INSERT INTO urls (short_code, long_url) VALUES ('perm','https://c.invalid')`); err != nil {
		t.Fatalf("seed permanent url: %v", err)
	}

	if err := s.expireURLs(ctx); err != nil {
		t.Fatalf("expireURLs: %v", err)
	}

	var remaining int
	if err := s.store.UsersDB.QueryRow(`SELECT COUNT(*) FROM urls`).Scan(&remaining); err != nil {
		t.Fatalf("query: %v", err)
	}
	if remaining != 2 {
		t.Errorf("remaining urls = %d, want 2", remaining)
	}
}

func TestSelfHealthCheckHealthyStore(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.selfHealthCheck(context.Background()); err != nil {
		t.Errorf("selfHealthCheck() = %v, want nil for a live store", err)
	}
}

func TestSelfHealthCheckClosedStoreReturnsError(t *testing.T) {
	s := newTestScheduler(t)
	_ = s.store.Close()
	if err := s.selfHealthCheck(context.Background()); err == nil {
		t.Error("selfHealthCheck() = nil, want an error for a closed store")
	}
}

func TestRenewSSLIsANoop(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.renewSSL(context.Background()); err != nil {
		t.Errorf("renewSSL() = %v, want nil (no-op)", err)
	}
}

func TestClusterHeartbeatIsANoop(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.clusterHeartbeat(context.Background()); err != nil {
		t.Errorf("clusterHeartbeat() = %v, want nil (no-op — no cluster peer tracking yet)", err)
	}
}

func TestUpdateGeoIPNilServiceIsANoop(t *testing.T) {
	s := newTestScheduler(t)
	s.geoip = nil
	if err := s.updateGeoIP(context.Background()); err != nil {
		t.Errorf("updateGeoIP() = %v, want nil when geoip service is unset", err)
	}
}

func TestUpdateBlocklistNoSourcesIsANoop(t *testing.T) {
	s := newTestScheduler(t)
	s.blocklistSources = nil
	if err := s.updateBlocklist(context.Background()); err != nil {
		t.Errorf("updateBlocklist() = %v, want nil with no sources configured", err)
	}
}

func TestUpdateCVEDoesNothingBeforeDataConfigIsWired(t *testing.T) {
	s := newTestScheduler(t)
	s.securityData = nil
	if err := s.updateCVE(context.Background()); err != nil {
		t.Errorf("updateCVE() = %v, want nil before data config is wired", err)
	}
}

func TestRunDailyBackupNoBackupDirIsANoop(t *testing.T) {
	s := newTestScheduler(t)
	s.backupDir = ""
	if err := s.runDailyBackup(context.Background()); err != nil {
		t.Errorf("runDailyBackup() = %v, want nil when backupDir is empty", err)
	}
}

func TestRunDailyBackupComplianceRequiredWithoutPasswordSkips(t *testing.T) {
	// AI.md PART 22: scheduled backups must never run unencrypted under
	// compliance mode — the run must be skipped (not failed) when no
	// backup password is available.
	s := newTestScheduler(t)
	s.backupDir = t.TempDir()
	s.configDir = t.TempDir()
	s.complianceRequired = true

	if err := s.runDailyBackup(context.Background()); err != nil {
		t.Errorf("runDailyBackup() = %v, want nil (skipped, not failed)", err)
	}
}

type fakeTorChecker struct {
	running     bool
	restartErr  error
	restartCall int32
}

func (f *fakeTorChecker) IsRunning() bool { return f.running }
func (f *fakeTorChecker) Restart() error {
	atomic.AddInt32(&f.restartCall, 1)
	return f.restartErr
}

func TestCheckTorHealthNilCheckerIsANoop(t *testing.T) {
	s := newTestScheduler(t)
	if err := s.checkTorHealth(context.Background()); err != nil {
		t.Errorf("checkTorHealth() = %v, want nil when no checker is registered", err)
	}
}

func TestCheckTorHealthRunningSkipsRestart(t *testing.T) {
	s := newTestScheduler(t)
	fc := &fakeTorChecker{running: true}
	s.SetTorChecker(fc)
	if err := s.checkTorHealth(context.Background()); err != nil {
		t.Errorf("checkTorHealth() = %v, want nil", err)
	}
	if atomic.LoadInt32(&fc.restartCall) != 0 {
		t.Error("Restart() was called even though Tor is running")
	}
}

func TestCheckTorHealthDownRestartsSuccessfully(t *testing.T) {
	s := newTestScheduler(t)
	fc := &fakeTorChecker{running: false}
	s.SetTorChecker(fc)
	if err := s.checkTorHealth(context.Background()); err != nil {
		t.Errorf("checkTorHealth() = %v, want nil after a successful restart", err)
	}
	if atomic.LoadInt32(&fc.restartCall) != 1 {
		t.Errorf("Restart() called %d times, want 1", fc.restartCall)
	}
}

func TestCheckTorHealthDownRestartFails(t *testing.T) {
	s := newTestScheduler(t)
	fc := &fakeTorChecker{running: false, restartErr: errors.New("exec failed")}
	s.SetTorChecker(fc)
	if err := s.checkTorHealth(context.Background()); err == nil {
		t.Error("checkTorHealth() = nil, want an error when restart fails")
	}
}

func TestDownloadToFileSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := fmt.Fprint(w, "payload"); err != nil {
			t.Errorf("write download payload: %v", err)
		}
	}))
	defer srv.Close()

	s := newTestScheduler(t)
	dest := t.TempDir() + "/out.txt"
	if err := s.downloadToFile(srv.URL, dest); err != nil {
		t.Fatalf("downloadToFile: %v", err)
	}
}

func TestDownloadToFileNon200ReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	s := newTestScheduler(t)
	dest := t.TempDir() + "/out.txt"
	if err := s.downloadToFile(srv.URL, dest); err == nil {
		t.Fatal("downloadToFile() = nil, want an error on HTTP 404")
	}
}

func TestUpdateBlocklistDownloadsEnabledSourcesOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := fmt.Fprint(w, "1.2.3.4"); err != nil {
			t.Errorf("write blocklist payload: %v", err)
		}
	}))
	defer srv.Close()

	s := newTestScheduler(t)
	s.dataDir = t.TempDir()
	s.blocklistSources = []config.BlocklistSource{
		{Name: "enabled-src", URL: srv.URL, Enabled: true},
		{Name: "disabled-src", URL: "http://127.0.0.1:1/unreachable", Enabled: false},
	}

	if err := s.updateBlocklist(context.Background()); err != nil {
		t.Fatalf("updateBlocklist: %v", err)
	}
	if _, err := os.Stat(s.dataDir + "/security/blocklists/enabled-src.txt"); err != nil {
		t.Errorf("expected downloaded file for the enabled source: %v", err)
	}
	if _, err := os.Stat(s.dataDir + "/security/blocklists/disabled-src.txt"); err == nil {
		t.Error("disabled source must not be downloaded")
	}
}

func TestSanitizeFilename(t *testing.T) {
	cases := []struct{ in, want string }{
		{"simple-name", "simple-name"},
		{"has spaces/slashes", "has_spaces_slashes"},
		{"", "source"},
		{"UPPER_lower123", "UPPER_lower123"},
	}
	for _, c := range cases {
		if got := sanitizeFilename(c.in); got != c.want {
			t.Errorf("sanitizeFilename(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNullIfEmpty(t *testing.T) {
	if got := nullIfEmpty(""); got != nil {
		t.Errorf("nullIfEmpty(\"\") = %v, want nil", got)
	}
	if got := nullIfEmpty("x"); got != "x" {
		t.Errorf("nullIfEmpty(\"x\") = %v, want \"x\"", got)
	}
}

func TestBoolToInt(t *testing.T) {
	if boolToInt(true) != 1 {
		t.Error("boolToInt(true) != 1")
	}
	if boolToInt(false) != 0 {
		t.Error("boolToInt(false) != 0")
	}
}

func TestStopCancelsAndMarksRunningTasksInterrupted(t *testing.T) {
	s := newTestScheduler(t)
	s.stopWait = 20 * time.Millisecond
	if _, err := s.store.ServerDB.Exec(`INSERT INTO scheduler_tasks (id,name,task_type,schedule,last_status) VALUES ('blocking','Blocking task','local','@every 1h','running')`); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	canceled := make(chan struct{})
	finished := make(chan struct{})
	taskItem := &task{id: "blocking", name: "Blocking task", taskType: "local", running: true, cron: &cronSchedule{every: time.Hour}, fn: func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		close(canceled)
		return ctx.Err()
	}}
	s.tasks = []*task{taskItem}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.runTask(taskItem)
		close(finished)
	}()
	<-started
	s.Stop()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("scheduler did not cancel the running task context")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("running task did not stop after cancellation")
	}
	var status string
	var detail sql.NullString
	if err := s.store.ServerDB.QueryRow(`SELECT last_status,last_error FROM scheduler_tasks WHERE id='blocking'`).Scan(&status, &detail); err != nil {
		t.Fatal(err)
	}
	if status != "interrupted" || !detail.Valid || detail.String != "interrupted by scheduler shutdown" {
		t.Fatalf("task shutdown state = %q, %v; want interrupted status", status, detail)
	}
}

func TestStartStopLifecycle(t *testing.T) {
	// End-to-end: Start() must initialize every task's DB row and Stop()
	// must release this node's locks and return promptly (loop's ticker is
	// 15s, well inside the 30s force-release timeout, but stopCh closes the
	// loop immediately so this test does not wait on the ticker at all).
	s := newTestScheduler(t)
	s.Start()
	s.Stop()

	var count int
	if err := s.store.ServerDB.QueryRow(`SELECT COUNT(*) FROM scheduler_tasks`).Scan(&count); err != nil {
		t.Fatalf("query: %v", err)
	}
	if count != 35 {
		t.Errorf("scheduler_tasks rows after Start = %d, want 35", count)
	}
	var locked int
	if err := s.store.ServerDB.QueryRow(`SELECT COUNT(*) FROM scheduler_tasks WHERE locked_by IS NOT NULL`).Scan(&locked); err != nil {
		t.Fatalf("query: %v", err)
	}
	if locked != 0 {
		t.Errorf("locked tasks after Stop = %d, want 0", locked)
	}
}

func TestSetAuditServiceAndMetricsAreOptional(t *testing.T) {
	// Both setters must be safe to skip entirely (nil auditSvc/metrics), and
	// runTask must not panic when they're unset.
	s := newTestScheduler(t)
	tk := newRegisteredTask(t, s, "no-observability-task", "local", "@every 15m", func(context.Context) error { return nil })
	s.loadOrInitTaskState(tk, time.Now())
	s.runTask(tk) // must not panic with auditSvc == nil and metrics == nil
}

func TestRunDailyBackupAuditsCreationAndIncrementalChanges(t *testing.T) {
	st := newTestStore(t)
	if err := st.EnsureGeneratedAppSecrets(context.Background()); err != nil {
		t.Fatalf("initialize required application secrets: %v", err)
	}
	configDir, dataDir, backupDir := t.TempDir(), t.TempDir(), t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(st, "", configDir, dataDir, backupDir, "1.0.0", nil, config.SecurityConfig{}, false, config.BackupRetentionConfig{MaxBackups: 5}, testConfig())
	s.SetBackupDiskThreshold(100)
	s.SetAuditService(service.NewAuditService(st))
	if err := s.runDailyBackup(context.Background()); err != nil {
		t.Fatalf("first daily backup: %v", err)
	}
	if err := os.WriteFile(configPath, []byte("server: {changed: true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.runDailyBackup(context.Background()); err != nil {
		t.Fatalf("second daily backup: %v", err)
	}
	var created, updated int
	if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='backup.created'`).Scan(&created); err != nil {
		t.Fatal(err)
	}
	if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='backup.daily_updated'`).Scan(&updated); err != nil {
		t.Fatal(err)
	}
	if created != 2 || updated != 1 {
		t.Fatalf("backup audit event counts: created=%d daily_updated=%d, want 2 and 1", created, updated)
	}
	var details string
	if err := st.ServerDB.QueryRow(`SELECT details FROM audit_log WHERE action='backup.daily_updated' ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(details, "filename=caslink-daily.tar.gz") || !strings.Contains(details, "files_changed=1") || !strings.Contains(details, "verified=true") {
		t.Fatalf("daily incremental audit details are incomplete: %q", details)
	}
}

func TestLogRotationDelegatesAuditLogToChainAwareRotator(t *testing.T) {
	called := false
	s := &Scheduler{logDir: t.TempDir()}
	s.SetAuditLogRotator(func() error {
		called = true
		return nil
	})
	if err := s.rotateLogs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("log rotation did not invoke the audit-chain rotator")
	}
}

func TestLogRotationHonorsGlobalCompressionSetting(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		t.Run(fmt.Sprintf("compress_%t", compressed), func(t *testing.T) {
			dir := t.TempDir()
			active := filepath.Join(dir, "server.log")
			if err := os.WriteFile(active, []byte("older log contents"), 0o600); err != nil {
				t.Fatal(err)
			}
			old := time.Now().Add(-48 * time.Hour)
			if err := os.Chtimes(active, old, old); err != nil {
				t.Fatal(err)
			}
			logs := config.DefaultConfig().Logs
			logs.Rotate = "daily"
			logs.Keep = "forever"
			logs.Compress = compressed
			s := &Scheduler{logDir: dir}
			s.SetLogRotationConfig(logs)
			if err := s.rotateLogs(context.Background()); err != nil {
				t.Fatal(err)
			}
			suffix := ""
			if compressed {
				suffix = ".gz"
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var archive string
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), "server.log.") && strings.HasSuffix(entry.Name(), suffix) {
					archive = filepath.Join(dir, entry.Name())
					break
				}
			}
			if archive == "" {
				t.Fatalf("no rotated archive with suffix %q found", suffix)
			}
			data, err := os.ReadFile(archive)
			if err != nil {
				t.Fatalf("read rotated archive: %v", err)
			}
			if compressed {
				reader, err := gzip.NewReader(bytes.NewReader(data))
				if err != nil {
					t.Fatalf("open gzip archive: %v", err)
				}
				decoded, err := io.ReadAll(reader)
				_ = reader.Close()
				if err != nil || string(decoded) != "older log contents" {
					t.Fatalf("decoded archive = %q, err = %v", decoded, err)
				}
			} else if string(data) != "older log contents" {
				t.Fatalf("plain archive = %q", data)
			}
			activeContents, err := os.ReadFile(active)
			if err != nil || len(activeContents) != 0 {
				t.Fatalf("active log after rotation = %q, err = %v", activeContents, err)
			}
		})
	}
}

func TestLogRotationUsesCustomAccessAndErrorFilesForGlobalAndPerKindPolicies(t *testing.T) {
	tests := []struct {
		name          string
		globalRotate  string
		accessRotate  string
		accessModTime time.Time
		accessSize    int
		errorModTime  time.Time
	}{
		{
			name:          "global time policy",
			globalRotate:  "daily",
			accessModTime: time.Now().Add(-48 * time.Hour),
			errorModTime:  time.Now().Add(-48 * time.Hour),
		},
		{
			name:          "per-kind access size and global error time",
			globalRotate:  "daily",
			accessRotate:  "1MB",
			accessModTime: time.Now(),
			accessSize:    1 << 20,
			errorModTime:  time.Now().Add(-48 * time.Hour),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			logs := config.DefaultConfig().Logs
			logs.Rotate = test.globalRotate
			logs.Keep = "1"
			logs.Compress = true
			logs.Access.File = "requests-custom.log"
			logs.Access.Rotate = test.accessRotate
			logs.Error.File = "failures-custom.log"
			for _, active := range []struct {
				name string
				data string
				mod  time.Time
			}{
				{name: logs.Access.File, data: strings.Repeat("a", max(test.accessSize, 12)), mod: test.accessModTime},
				{name: logs.Error.File, data: "database error", mod: test.errorModTime},
			} {
				path := filepath.Join(dir, active.name)
				if err := os.WriteFile(path, []byte(active.data), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(path, active.mod, active.mod); err != nil {
					t.Fatal(err)
				}
			}
			oldArchiveTime := time.Now().Add(-72 * time.Hour)
			for _, name := range []string{logs.Access.File, logs.Error.File} {
				oldArchive := filepath.Join(dir, name+".2025-01-01.gz")
				if err := os.WriteFile(oldArchive, []byte("old archive"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(oldArchive, oldArchiveTime, oldArchiveTime); err != nil {
					t.Fatal(err)
				}
			}
			s := &Scheduler{logDir: dir}
			s.SetLogRotationConfig(logs)
			if err := s.rotateLogs(context.Background()); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{logs.Access.File, logs.Error.File} {
				oldArchive := filepath.Join(dir, name+".2025-01-01.gz")
				if _, err := os.Stat(oldArchive); !os.IsNotExist(err) {
					t.Fatalf("old archive for custom log %q remains or could not be checked: %v", name, err)
				}
				activePath := filepath.Join(dir, name)
				activeContents, err := os.ReadFile(activePath)
				if err != nil || len(activeContents) != 0 {
					t.Fatalf("active custom log %q after rotation = %q, err = %v", name, activeContents, err)
				}
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				archives := 0
				foundCompressed := false
				for _, entry := range entries {
					if strings.HasPrefix(entry.Name(), name+".") {
						archives++
						foundCompressed = foundCompressed || strings.HasSuffix(entry.Name(), ".gz")
					}
				}
				if archives != 1 || !foundCompressed {
					t.Fatalf("custom log %q archives = %d, compressed = %t; want one retained gzip archive", name, archives, foundCompressed)
				}
			}
		})
	}
}

func TestSetLogRotationConfigStoresPerKindPolicies(t *testing.T) {
	s := &Scheduler{}
	logs := config.DefaultConfig().Logs
	logs.Rotate = "monthly,2GB"
	logs.Keep = "4"
	logs.Compress = true
	logs.Access.Rotate = "daily"
	logs.Access.File = "requests.log"
	auditCompress := false
	logs.Audit.Compress = &auditCompress
	s.SetLogRotationConfig(logs)
	policies := s.rotationPolicies()
	var access, server, audit config.LogRotationPolicy
	for _, policy := range policies {
		switch policy.Kind {
		case "access":
			access = policy
		case "server":
			server = policy
		case "audit":
			audit = policy
		}
	}
	if access.File != "requests.log" || access.Rotate != "daily" || access.Keep != "4" || !access.Compress {
		t.Fatalf("access rotation policy = %+v", access)
	}
	if server.Rotate != "monthly,2GB" || server.Keep != "4" || !server.Compress {
		t.Fatalf("server rotation policy = %+v", server)
	}
	if audit.Rotate != "daily" || audit.Keep != "none" || audit.Compress {
		t.Fatalf("audit overrides were not preserved: %+v", audit)
	}
}

func TestLogRotationDueSupportsTimeSizeCombinedAndNeverPolicies(t *testing.T) {
	now := time.Date(2025, time.February, 3, 12, 0, 0, 0, time.UTC)
	sameDay := rotationTestFileInfo{mod: now.Add(-time.Hour)}
	previousDay := rotationTestFileInfo{mod: now.AddDate(0, 0, -1)}
	previousWeek := rotationTestFileInfo{mod: now.AddDate(0, 0, -1)}
	previousMonth := rotationTestFileInfo{mod: time.Date(2025, time.January, 31, 23, 0, 0, 0, time.UTC)}
	previousYear := rotationTestFileInfo{mod: time.Date(2024, time.December, 31, 23, 0, 0, 0, time.UTC)}
	large := rotationTestFileInfo{size: 50 * 1024 * 1024, mod: now}
	tests := []struct {
		name   string
		policy string
		info   rotationTestFileInfo
		want   bool
	}{
		{name: "daily boundary", policy: "daily", info: previousDay, want: true},
		{name: "daily same day", policy: "daily", info: sameDay, want: false},
		{name: "weekly boundary", policy: "weekly", info: previousWeek, want: true},
		{name: "monthly boundary", policy: "monthly", info: previousMonth, want: true},
		{name: "yearly boundary", policy: "yearly", info: previousYear, want: true},
		{name: "size", policy: "50MB", info: large, want: true},
		{name: "combined size first", policy: "weekly,50MB", info: large, want: true},
		{name: "never", policy: "never", info: large, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := logRotationDue(test.policy, test.info, now); got != test.want {
				t.Errorf("logRotationDue(%q) = %t, want %t", test.policy, got, test.want)
			}
		})
	}
}

type rotationTestFileInfo struct {
	size int64
	mod  time.Time
}

func (rotationTestFileInfo) Name() string            { return "log" }
func (info rotationTestFileInfo) Size() int64        { return info.size }
func (rotationTestFileInfo) Mode() os.FileMode       { return 0o600 }
func (info rotationTestFileInfo) ModTime() time.Time { return info.mod }
func (rotationTestFileInfo) IsDir() bool             { return false }
func (rotationTestFileInfo) Sys() any                { return nil }

func TestLogRotationUsesConfiguredRetentionAndKeepsAuditArchives(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-8 * 24 * time.Hour)
	rotatedPath := filepath.Join(dir, "server.log.2026-11-23.gz")
	auditPath := filepath.Join(dir, "audit.log.2026-11-23.gz")
	for _, path := range []string{rotatedPath, auditPath} {
		if err := os.WriteFile(path, []byte("archive"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	logs := config.DefaultConfig().Logs
	logs.Keep = "7d"
	s := &Scheduler{logDir: dir}
	s.SetLogRotationConfig(logs)
	if err := s.rotateLogs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(rotatedPath); !os.IsNotExist(err) {
		t.Fatalf("old rotated log still exists or could not be checked: %v", err)
	}
	if _, err := os.Stat(auditPath); err != nil {
		t.Fatalf("audit archive was affected by log retention: %v", err)
	}
}

func TestLogRotationRetentionNoneAndFileCount(t *testing.T) {
	for _, test := range []struct {
		keep string
		want int
	}{{keep: "none", want: 0}, {keep: "2", want: 2}} {
		t.Run(test.keep, func(t *testing.T) {
			dir := t.TempDir()
			now := time.Now().UTC()
			for i := 0; i < 3; i++ {
				path := filepath.Join(dir, fmt.Sprintf("server.log.2025-01-0%d", i+1))
				if err := os.WriteFile(path, []byte("archive"), 0o600); err != nil {
					t.Fatal(err)
				}
				modified := now.Add(time.Duration(i-3) * time.Hour)
				if err := os.Chtimes(path, modified, modified); err != nil {
					t.Fatal(err)
				}
			}
			logs := config.DefaultConfig().Logs
			logs.Keep = test.keep
			s := &Scheduler{logDir: dir}
			s.SetLogRotationConfig(logs)
			if err := s.rotateLogs(context.Background()); err != nil {
				t.Fatal(err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			remaining := 0
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), "server.log.") {
					remaining++
				}
			}
			if remaining != test.want {
				t.Fatalf("retained server archives = %d, want %d", remaining, test.want)
			}
		})
	}
}
