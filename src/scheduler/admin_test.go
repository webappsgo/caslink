package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

type deadlineRecordingSchedulerDB struct {
	store.DatabaseAccess
	deadlines      []time.Time
	writeDeadlines []time.Time
}

func (db *deadlineRecordingSchedulerDB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	if deadline, ok := ctx.Deadline(); ok {
		db.deadlines = append(db.deadlines, deadline)
	}
	return db.DatabaseAccess.QueryRowContext(ctx, query, args...)
}

func (db *deadlineRecordingSchedulerDB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if deadline, ok := ctx.Deadline(); ok {
		db.deadlines = append(db.deadlines, deadline)
	}
	return db.DatabaseAccess.QueryContext(ctx, query, args...)
}

func (db *deadlineRecordingSchedulerDB) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if deadline, ok := ctx.Deadline(); ok {
		db.writeDeadlines = append(db.writeDeadlines, deadline)
	}
	return db.DatabaseAccess.ExecContext(ctx, query, args...)
}

func (db *deadlineRecordingSchedulerDB) ExecContextWithTimeout(ctx context.Context, timeout time.Duration, query string, args ...any) (sql.Result, error) {
	writeCtx, cancelWrite := context.WithTimeout(ctx, timeout)
	defer cancelWrite()
	if deadline, ok := writeCtx.Deadline(); ok {
		db.writeDeadlines = append(db.writeDeadlines, deadline)
	}
	if writer, ok := db.DatabaseAccess.(interface {
		ExecContextWithTimeout(context.Context, time.Duration, string, ...any) (sql.Result, error)
	}); ok {
		return writer.ExecContextWithTimeout(ctx, timeout, query, args...)
	}
	return db.DatabaseAccess.ExecContext(writeCtx, query, args...)
}

func requireSchedulerDeadline(t *testing.T, deadline time.Time, want time.Duration) {
	t.Helper()
	remaining := time.Until(deadline)
	if remaining < want-time.Second || remaining > want {
		t.Fatalf("deadline has %s remaining, want within 1s of %s", remaining, want)
	}
}

func TestSchedulerSnapshotsUseFiveSecondDeadlines(t *testing.T) {
	s := newAdminTestScheduler(t)
	db := &deadlineRecordingSchedulerDB{DatabaseAccess: s.store.ServerDB}
	s.store.ServerDB = db
	views := s.ListTasks(context.Background())
	if len(db.deadlines) != len(views) {
		t.Fatalf("recorded %d query deadlines for %d task snapshots", len(db.deadlines), len(views))
	}
	for index, deadline := range db.deadlines {
		remaining := time.Until(deadline)
		if remaining < 4*time.Second || remaining > 5*time.Second {
			t.Errorf("task snapshot %d deadline has %s remaining, want within 1s of 5s", index, remaining)
		}
	}
}

func TestSchedulerStateUsesOperationDeadlines(t *testing.T) {
	t.Run("load task state", func(t *testing.T) {
		s := newAdminTestScheduler(t)
		db := &deadlineRecordingSchedulerDB{DatabaseAccess: s.store.ServerDB}
		s.store.ServerDB = db
		s.loadOrInitTaskState(s.findTask("healthcheck_self"), time.Now())
		if len(db.deadlines) != 1 || len(db.writeDeadlines) != 1 {
			t.Fatalf("query deadlines=%d write deadlines=%d, want one each", len(db.deadlines), len(db.writeDeadlines))
		}
		requireSchedulerDeadline(t, db.deadlines[0], 5*time.Second)
		requireSchedulerDeadline(t, db.writeDeadlines[0], 10*time.Second)
	})

	t.Run("update task setting", func(t *testing.T) {
		s := newAdminTestScheduler(t)
		db := &deadlineRecordingSchedulerDB{DatabaseAccess: s.store.ServerDB}
		s.store.ServerDB = db
		if err := s.SetTaskEnabled(context.Background(), "backup_daily", false); err != nil {
			t.Fatalf("SetTaskEnabled: %v", err)
		}
		if len(db.deadlines) != 1 || len(db.writeDeadlines) != 1 {
			t.Fatalf("query deadlines=%d write deadlines=%d, want one each", len(db.deadlines), len(db.writeDeadlines))
		}
		requireSchedulerDeadline(t, db.deadlines[0], 5*time.Second)
		requireSchedulerDeadline(t, db.writeDeadlines[0], 10*time.Second)
	})
}

func TestTaskHistoryUsesFiveSecondReadDeadline(t *testing.T) {
	s := newAdminTestScheduler(t)
	db := &deadlineRecordingSchedulerDB{DatabaseAccess: s.store.ServerDB}
	s.store.ServerDB = db
	if _, err := s.TaskHistory(context.Background(), "healthcheck_self", 10); err != nil {
		t.Fatalf("TaskHistory: %v", err)
	}
	if len(db.deadlines) != 1 {
		t.Fatalf("query deadlines=%d, want one", len(db.deadlines))
	}
	requireSchedulerDeadline(t, db.deadlines[0], 5*time.Second)
}

func TestSchedulerLockWritesUseTenSecondDeadlines(t *testing.T) {
	s := newAdminTestScheduler(t)
	db := &deadlineRecordingSchedulerDB{DatabaseAccess: s.store.ServerDB}
	s.store.ServerDB = db
	task := s.findTask("healthcheck_self")
	if !s.acquireLockContext(context.Background(), task) {
		t.Fatal("acquireLockContext failed")
	}
	requireSchedulerWriteDeadlines(t, db.writeDeadlines, 10*time.Second, 1)
	db.writeDeadlines = nil
	s.releaseLock(task)
	requireSchedulerWriteDeadlines(t, db.writeDeadlines, 10*time.Second, 1)
}

func requireSchedulerWriteDeadlines(t *testing.T, deadlines []time.Time, want time.Duration, count int) {
	t.Helper()
	if len(deadlines) != count {
		t.Fatalf("write deadlines=%d, want %d", len(deadlines), count)
	}
	for _, deadline := range deadlines {
		requireSchedulerDeadline(t, deadline, want)
	}
}

func TestScheduledBulkDatabaseOperationsUseSixtySecondDeadlines(t *testing.T) {
	tests := []struct {
		name         string
		run          func(*Scheduler) error
		usersWrites  int
		serverWrites int
	}{
		{name: "token cleanup", run: func(s *Scheduler) error { return s.cleanupTokens(context.Background()) }, usersWrites: 2, serverWrites: 1},
		{name: "URL expiry", run: func(s *Scheduler) error { return s.expireURLs(context.Background()) }, usersWrites: 1},
		{name: "session cleanup", run: func(s *Scheduler) error { return s.cleanupSessions(context.Background()) }, usersWrites: 1, serverWrites: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := newAdminTestScheduler(t)
			usersDB := &deadlineRecordingSchedulerDB{DatabaseAccess: s.store.UsersDB}
			serverDB := &deadlineRecordingSchedulerDB{DatabaseAccess: s.store.ServerDB}
			s.store.UsersDB = usersDB
			s.store.ServerDB = serverDB
			if err := test.run(s); err != nil {
				t.Fatalf("bulk operation: %v", err)
			}
			if len(usersDB.writeDeadlines) != test.usersWrites || len(serverDB.writeDeadlines) != test.serverWrites {
				t.Fatalf("users.db write deadlines=%d, server.db write deadlines=%d, want %d/%d", len(usersDB.writeDeadlines), len(serverDB.writeDeadlines), test.usersWrites, test.serverWrites)
			}
			for _, deadline := range append(usersDB.writeDeadlines, serverDB.writeDeadlines...) {
				requireSchedulerDeadline(t, deadline, 60*time.Second)
			}
		})
	}
}

// newAdminTestScheduler builds a scheduler with the full built-in task set
// registered and each task's row initialised in scheduler_tasks (the state the
// admin control surface reads and mutates), without starting the ticker loop.
func newAdminTestScheduler(t *testing.T) *Scheduler {
	t.Helper()
	s := newTestScheduler(t)
	s.addTasks()
	now := time.Now()
	for _, tk := range s.tasks {
		s.loadOrInitTaskState(tk, now)
	}
	return s
}

func TestListTasksReturnsEveryRegisteredTask(t *testing.T) {
	s := newAdminTestScheduler(t)
	views := s.ListTasks(context.Background())
	if len(views) != len(s.tasks) {
		t.Fatalf("ListTasks returned %d views, want %d", len(views), len(s.tasks))
	}

	byID := map[string]TaskView{}
	for _, v := range views {
		byID[v.ID] = v
	}

	// A non-skippable critical task must be flagged and enabled.
	sc, ok := byID[s.taskStateID(s.findTask("session_cleanup"))]
	if !ok {
		t.Fatal("session_cleanup missing from ListTasks")
	}
	if !sc.NonSkippable {
		t.Error("session_cleanup should be NonSkippable")
	}
	if !sc.Enabled {
		t.Error("session_cleanup should be enabled")
	}
	if sc.NextRun.IsZero() {
		t.Error("session_cleanup NextRun should be set after loadOrInitTaskState")
	}

	// A skippable task must not be flagged non-skippable.
	if bh, ok := byID[s.taskStateID(s.findTask("backup_hourly"))]; ok && bh.NonSkippable {
		t.Error("backup_hourly should be skippable")
	}
}

func TestTaskByIDUnknownReturnsErrTaskNotFound(t *testing.T) {
	s := newAdminTestScheduler(t)
	if _, err := s.TaskByID(context.Background(), "does_not_exist"); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("TaskByID(unknown) err = %v, want ErrTaskNotFound", err)
	}
}

func TestSetTaskEnabledPersistsAndRefusesCriticalDisable(t *testing.T) {
	s := newAdminTestScheduler(t)
	ctx := context.Background()

	// Disabling a skippable task succeeds and persists to scheduler_tasks.
	if err := s.SetTaskEnabled(ctx, "backup_daily", false); err != nil {
		t.Fatalf("SetTaskEnabled(backup_daily,false) err = %v", err)
	}
	v, err := s.TaskByID(ctx, "backup_daily")
	if err != nil {
		t.Fatalf("TaskByID(backup_daily) err = %v", err)
	}
	if v.Enabled {
		t.Error("backup_daily should be disabled after SetTaskEnabled(false)")
	}
	// Confirm durability: the row's enabled column is 0.
	var enabled int
	if err := s.store.ServerDB.QueryRow(
		`SELECT enabled FROM scheduler_tasks WHERE id=?`, s.taskStateID(s.findTask("backup_daily"))).Scan(&enabled); err != nil {
		t.Fatalf("query enabled: %v", err)
	}
	if enabled != 0 {
		t.Errorf("persisted enabled = %d, want 0", enabled)
	}

	// Re-enabling works.
	if err := s.SetTaskEnabled(ctx, "backup_daily", true); err != nil {
		t.Fatalf("SetTaskEnabled(backup_daily,true) err = %v", err)
	}

	// Disabling a non-skippable critical task is refused and changes nothing.
	if err := s.SetTaskEnabled(ctx, "session_cleanup", false); !errors.Is(err, ErrTaskNotSkippable) {
		t.Fatalf("SetTaskEnabled(session_cleanup,false) err = %v, want ErrTaskNotSkippable", err)
	}
	v, err = s.TaskByID(ctx, "session_cleanup")
	if err != nil {
		t.Fatalf("TaskByID(session_cleanup) err = %v", err)
	}
	if !v.Enabled {
		t.Error("session_cleanup must remain enabled after refused disable")
	}

	// Unknown task id.
	if err := s.SetTaskEnabled(ctx, "nope", true); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("SetTaskEnabled(nope) err = %v, want ErrTaskNotFound", err)
	}
}

func TestSetTaskScheduleValidatesAndPersists(t *testing.T) {
	s := newAdminTestScheduler(t)
	ctx := context.Background()
	if err := s.SetTaskSchedule(ctx, "geoip_update", "15 4 * * 0"); err != nil {
		t.Fatal(err)
	}
	view, err := s.TaskByID(ctx, "geoip_update")
	if err != nil || view.Schedule != "15 4 * * 0" {
		t.Fatalf("updated view = %+v, err=%v", view, err)
	}
	var stored string
	if err := s.store.ServerDB.QueryRow(`SELECT schedule FROM scheduler_tasks WHERE id=?`, s.taskStateID(s.findTask("geoip_update"))).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != view.Schedule {
		t.Fatalf("stored schedule = %q", stored)
	}
	task := s.findTask("geoip_update")
	configured, err := parseCronSchedule("0 3 * * 0")
	if err != nil {
		t.Fatal(err)
	}
	task.schedule = "0 3 * * 0"
	task.cron = configured
	s.loadOrInitTaskState(task, time.Now())
	if task.schedule != "15 4 * * 0" {
		t.Fatalf("reloaded schedule = %q, want persisted schedule", task.schedule)
	}
	if err := s.SetTaskSchedule(ctx, "geoip_update", "bad"); err == nil {
		t.Fatal("invalid schedule was accepted")
	}
	if err := s.SetTaskSchedule(ctx, "missing", "0 0 * * *"); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("unknown task error = %v", err)
	}
}

func TestClusterPruneCadenceCannotBeChanged(t *testing.T) {
	s := newAdminTestScheduler(t)
	task := newRegisteredTask(t, s, "cluster_prune", "global", "@every 1m", nil)
	s.tasks = append(s.tasks, task)
	s.loadOrInitTaskState(task, time.Now())
	if err := s.SetTaskSchedule(context.Background(), task.id, "@every 10m"); !errors.Is(err, ErrTaskScheduleImmutable) {
		t.Fatalf("SetTaskSchedule(cluster_prune) error = %v, want ErrTaskScheduleImmutable", err)
	}
	var stored string
	if err := s.store.ServerDB.QueryRow(`SELECT schedule FROM scheduler_tasks WHERE id=?`, s.taskStateID(task)).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "@every 1m" {
		t.Fatalf("cluster_prune stored schedule = %q, want @every 1m", stored)
	}
	longSchedule, err := parseCronSchedule("@every 10m")
	if err != nil {
		t.Fatal(err)
	}
	task.schedule = "@every 10m"
	task.cron = longSchedule
	if _, err := s.store.ServerDB.Exec(`UPDATE scheduler_tasks SET schedule=?, next_run=? WHERE id=?`, "@every 10m", time.Now().Add(10*time.Minute).Unix(), s.taskStateID(task)); err != nil {
		t.Fatal(err)
	}
	s.loadOrInitTaskState(task, time.Now())
	if task.schedule != "@every 1m" {
		t.Fatalf("cluster_prune startup schedule = %q, want @every 1m", task.schedule)
	}
	if err := s.store.ServerDB.QueryRow(`SELECT schedule FROM scheduler_tasks WHERE id=?`, s.taskStateID(task)).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "@every 1m" {
		t.Fatalf("cluster_prune restored schedule = %q, want @every 1m", stored)
	}
}

func TestRunNowRejectsAlreadyRunning(t *testing.T) {
	s := newAdminTestScheduler(t)

	tk := s.findTask("healthcheck_self")
	if tk == nil {
		t.Fatal("healthcheck_self not registered")
	}
	// Simulate an in-flight execution.
	tk.mu.Lock()
	tk.running = true
	tk.mu.Unlock()

	if err := s.RunNow("healthcheck_self"); !errors.Is(err, ErrTaskRunning) {
		t.Fatalf("RunNow(running) err = %v, want ErrTaskRunning", err)
	}

	tk.mu.Lock()
	tk.running = false
	tk.mu.Unlock()

	if err := s.RunNow("nope"); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("RunNow(unknown) err = %v, want ErrTaskNotFound", err)
	}
}

func TestRunNowExecutesTaskAndRecordsHistory(t *testing.T) {
	s := newAdminTestScheduler(t)

	// Replace a task's function with a fast, deterministic one so RunNow's
	// async execution completes quickly and writes a history row.
	tk := s.findTask("healthcheck_self")
	if tk == nil {
		t.Fatal("healthcheck_self not registered")
	}
	tk.fn = func(ctx context.Context) error { return nil }

	if err := s.RunNow("healthcheck_self"); err != nil {
		t.Fatalf("RunNow err = %v", err)
	}
	// Wait for the async execution launched by RunNow to finish.
	s.wg.Wait()

	entries, err := s.TaskHistory(context.Background(), "healthcheck_self", 10)
	if err != nil {
		t.Fatalf("TaskHistory err = %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected at least one history entry after RunNow")
	}
	if entries[0].Status != "success" {
		t.Errorf("history status = %q, want success", entries[0].Status)
	}
}

func TestTaskHistoryUnknownTask(t *testing.T) {
	s := newAdminTestScheduler(t)
	if _, err := s.TaskHistory(context.Background(), "nope", 10); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("TaskHistory(unknown) err = %v, want ErrTaskNotFound", err)
	}
}
