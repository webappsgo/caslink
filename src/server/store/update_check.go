package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// UpdateCheckResult is the last successful check for the server release channel.
type UpdateCheckResult struct {
	Channel   string
	Current   string
	Latest    string
	Available bool
	CheckedAt time.Time
}

// PersistUpdateCheck records a successful manual or scheduled update check.
func (s *Store) PersistUpdateCheck(ctx context.Context, channel, current, latest string, available bool, checkedAt time.Time) error {
	if s == nil || s.ServerDB == nil {
		return errors.New("update status store is unavailable")
	}
	if channel == "" || current == "" || latest == "" || checkedAt.IsZero() {
		return errors.New("update check result is incomplete")
	}
	checkedAt = checkedAt.UTC()
	return s.Write(ctx, ServerRole, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO update_check_state(id,channel,current_version,latest_version,available,checked_at) VALUES('server',?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET channel=excluded.channel,current_version=excluded.current_version,latest_version=excluded.latest_version,available=excluded.available,checked_at=excluded.checked_at`, channel, current, latest, available, checkedAt.Unix())
		return err
	})
}

// ReadUpdateCheck returns the last successful check, or sql.ErrNoRows.
func (s *Store) ReadUpdateCheck(ctx context.Context) (UpdateCheckResult, error) {
	if s == nil || s.ServerDB == nil {
		return UpdateCheckResult{}, errors.New("update status store is unavailable")
	}
	var result UpdateCheckResult
	var checkedAt int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	err := s.ServerDB.QueryRowContext(queryCtx, `SELECT channel,current_version,latest_version,available,checked_at FROM update_check_state WHERE id='server'`).Scan(
		&result.Channel, &result.Current, &result.Latest, &result.Available, &checkedAt,
	)
	if err != nil {
		return UpdateCheckResult{}, err
	}
	result.CheckedAt = time.Unix(checkedAt, 0).UTC()
	return result, nil
}

// LatestUpdateCheckAttempt returns the latest scheduler status for update_check.
func (s *Store) LatestUpdateCheckAttempt(ctx context.Context) (string, error) {
	if s == nil || s.ServerDB == nil {
		return "", errors.New("update status store is unavailable")
	}
	var status string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	err := s.ServerDB.QueryRowContext(queryCtx, `SELECT status FROM scheduler_history WHERE task_id='update_check' ORDER BY started_at DESC,id DESC LIMIT 1`).Scan(&status)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("read latest update check task status: %w", err)
	}
	return status, nil
}
