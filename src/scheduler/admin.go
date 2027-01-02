package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Admin-facing control surface for the scheduler, backing the
// /server/{admin_path}/scheduler admin page and the AI.md PART 19
// "API Endpoints" (list, run, enable, disable, history). These methods are
// the only supported way to mutate live task state at runtime — the ticker
// loop (tick) and these methods coordinate through each task's mutex.

var (
	// ErrTaskNotFound is returned when no registered task has the given id.
	ErrTaskNotFound = errors.New("scheduler: task not found")
	// ErrTaskRunning is returned by RunNow when the task is already executing.
	ErrTaskRunning = errors.New("scheduler: task is already running")
	// ErrTaskNotSkippable is returned when disabling a critical task that
	// AI.md PART 19 marks non-skippable.
	ErrTaskNotSkippable = errors.New("scheduler: task is critical and cannot be disabled")
	// ErrInvalidSchedule is returned when a requested task schedule is invalid.
	ErrInvalidSchedule = errors.New("scheduler: invalid task schedule")
	// ErrTaskScheduleImmutable is returned when a task has a contract-fixed cadence.
	ErrTaskScheduleImmutable = errors.New("scheduler: task schedule is fixed")
)

// TaskView is a read-only snapshot of one task's live and persisted state,
// combining the in-memory schedule/run flags with the durable counters from
// scheduler_tasks. Times are zero when not yet set.
type TaskView struct {
	ID           string
	Name         string
	Type         string // "global" or "local"
	Schedule     string
	Enabled      bool
	Running      bool
	NonSkippable bool // true → the enable/disable toggle is locked on
	NextRun      time.Time
	LastRun      time.Time
	LastStatus   string
	LastError    string
	RunCount     int64
	FailCount    int64
}

// HistoryEntry is one row of a task's execution history (scheduler_history).
type HistoryEntry struct {
	StartedAt  time.Time
	FinishedAt time.Time
	Status     string
	Error      string
	DurationMs int64
}

// findTask returns the registered task with the given id, or nil.
func (s *Scheduler) findTask(id string) *task {
	for _, t := range s.tasks {
		if t.id == id || s.taskStateID(t) == id {
			return t
		}
	}
	return nil
}

// snapshot builds a TaskView for t, reading its live flags under t.mu and
// joining the persisted counters from scheduler_tasks.
func (s *Scheduler) snapshot(ctx context.Context, t *task) TaskView {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t.mu.Lock()
	v := TaskView{
		ID:           s.taskStateID(t),
		Name:         t.name,
		Type:         t.taskType,
		Schedule:     t.schedule,
		Enabled:      t.enabled,
		Running:      t.running,
		NonSkippable: nonSkippableTasks[t.id],
		NextRun:      t.nextRun,
	}
	t.mu.Unlock()

	var lastRunUnix sql.NullInt64
	var lastStatus, lastError sql.NullString
	var runCount, failCount int64
	row := s.store.ServerDB.QueryRowContext(queryCtx,
		`SELECT last_run, last_status, last_error, run_count, fail_count FROM scheduler_tasks WHERE id = ?`, s.taskStateID(t))
	if err := row.Scan(&lastRunUnix, &lastStatus, &lastError, &runCount, &failCount); err == nil {
		if lastRunUnix.Valid && lastRunUnix.Int64 > 0 {
			v.LastRun = time.Unix(lastRunUnix.Int64, 0)
		}
		v.LastStatus = lastStatus.String
		v.LastError = lastError.String
		v.RunCount = runCount
		v.FailCount = failCount
	}
	return v
}

// ListTasks returns a snapshot of every registered task in registration order,
// for the admin scheduler overview and the list API endpoint.
func (s *Scheduler) ListTasks(ctx context.Context) []TaskView {
	views := make([]TaskView, 0, len(s.tasks))
	for _, t := range s.tasks {
		views = append(views, s.snapshot(ctx, t))
	}
	return views
}

// TaskByID returns a snapshot of a single task, or ErrTaskNotFound.
func (s *Scheduler) TaskByID(ctx context.Context, id string) (TaskView, error) {
	t := s.findTask(id)
	if t == nil {
		return TaskView{}, ErrTaskNotFound
	}
	return s.snapshot(ctx, t), nil
}

// SetTaskEnabled enables or disables a task at runtime and persists the change
// to scheduler_tasks so it survives a restart (AI.md PART 19 persistent state).
// Disabling a non-skippable critical task returns ErrTaskNotSkippable and makes
// no change.
func (s *Scheduler) SetTaskEnabled(ctx context.Context, id string, enabled bool) error {
	return s.UpdateTaskSettings(ctx, id, &enabled, nil)
}

// SetTaskSchedule validates, applies and persists a task's new schedule.
func (s *Scheduler) SetTaskSchedule(ctx context.Context, id, schedule string) error {
	return s.UpdateTaskSettings(ctx, id, nil, &schedule)
}

// UpdateTaskSettings validates and persists one or both mutable task settings
// in one database statement before publishing them to the scheduler loop.
func (s *Scheduler) UpdateTaskSettings(ctx context.Context, id string, enabled *bool, schedule *string) error {
	t := s.findTask(id)
	if t == nil {
		return ErrTaskNotFound
	}
	if enabled == nil && schedule == nil {
		return errors.New("scheduler: no task settings provided")
	}
	if enabled != nil && !*enabled && nonSkippableTasks[t.id] {
		return ErrTaskNotSkippable
	}
	if schedule != nil && t.id == "cluster_prune" && strings.TrimSpace(*schedule) != "@every 1m" {
		return ErrTaskScheduleImmutable
	}
	if schedule != nil && t.id == "cluster_prune" && enabled == nil {
		return nil
	}
	var parsed *cronSchedule
	var normalizedSchedule string
	var nextRun time.Time
	if schedule != nil {
		var err error
		parsed, err = parseCronSchedule(*schedule)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidSchedule, err)
		}
		normalizedSchedule = strings.TrimSpace(*schedule)
		nextRun = parsed.Next(time.Now(), s.loc)
		if t.taskType == "local" && isDatasetTask(t.id) {
			nextRun = nextRun.Add(s.datasetStagger())
		}
	}
	setClauses := make([]string, 0, 3)
	args := make([]any, 0, 5)
	if enabled != nil {
		setClauses = append(setClauses, "enabled=?")
		args = append(args, boolToInt(*enabled))
	}
	if schedule != nil {
		setClauses = append(setClauses, "schedule=?", "next_run=?")
		args = append(args, normalizedSchedule, nextRun.Unix())
	}
	stateID := s.taskStateID(t)
	args = append(args, stateID)
	t.mu.Lock()
	defer t.mu.Unlock()
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	var storedID string
	if err := s.store.ServerDB.QueryRowContext(queryCtx, `SELECT id FROM scheduler_tasks WHERE id=?`, stateID).Scan(&storedID); err != nil {
		cancelQuery()
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTaskNotFound
		}
		return err
	}
	cancelQuery()
	writeCtx, cancelWrite := context.WithTimeout(ctx, 10*time.Second)
	defer cancelWrite()
	if _, err := s.store.ServerDB.ExecContext(writeCtx,
		`UPDATE scheduler_tasks SET `+strings.Join(setClauses, ",")+` WHERE id=?`, args...); err != nil {
		return err
	}
	if enabled != nil {
		t.enabled = *enabled
	}
	if schedule != nil {
		t.schedule = normalizedSchedule
		t.cron = parsed
		t.nextRun = nextRun
	}
	return nil
}

// RunNow triggers an immediate execution of a task, respecting the same
// running-lock and cluster-lock path as a scheduled tick. It returns
// ErrTaskRunning if the task is already executing, or ErrTaskNotFound. A
// disabled task can still be run on demand (an explicit admin action), matching
// the AI.md PART 19 "Run Now" button semantics.
func (s *Scheduler) RunNow(id string) error {
	t := s.findTask(id)
	if t == nil {
		return ErrTaskNotFound
	}

	t.mu.Lock()
	if t.running {
		t.mu.Unlock()
		return ErrTaskRunning
	}
	t.running = true
	t.mu.Unlock()

	if s.metrics != nil {
		s.metrics.SchedulerTasksRunning.WithLabelValues(t.id).Set(1)
	}

	s.wg.Add(1)
	go func(t *task) {
		defer s.wg.Done()
		s.runTask(t)
	}(t)
	return nil
}

// TaskHistory returns up to limit recent execution records for a task, newest
// first (AI.md PART 19 "History — Last 100 executions per task"). limit is
// clamped to 1..100.
func (s *Scheduler) TaskHistory(ctx context.Context, id string, limit int) ([]HistoryEntry, error) {
	if s.findTask(id) == nil {
		return nil, ErrTaskNotFound
	}
	if limit <= 0 || limit > 100 {
		limit = 100
	}

	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.store.ServerDB.QueryContext(queryCtx,
		`SELECT started_at, finished_at, status, COALESCE(error,''), COALESCE(duration_ms,0)
		FROM scheduler_history WHERE task_id=? ORDER BY started_at DESC, id DESC LIMIT ?`, s.taskStateID(s.findTask(id)), limit)
	if err != nil {
		return nil, err
	}
	var out []HistoryEntry
	for rows.Next() {
		var startedUnix, finishedUnix, durationMs int64
		var status, errStr string
		if err := rows.Scan(&startedUnix, &finishedUnix, &status, &errStr, &durationMs); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		e := HistoryEntry{
			StartedAt:  time.Unix(startedUnix, 0),
			Status:     status,
			Error:      errStr,
			DurationMs: durationMs,
		}
		if finishedUnix > 0 {
			e.FinishedAt = time.Unix(finishedUnix, 0)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, nil
}
