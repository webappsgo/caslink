package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

// RateLimitCounter is a persisted snapshot of one in-memory sliding counter.
type RateLimitCounter struct {
	Key         string
	Count       int
	Previous    int
	WindowStart time.Time
	UpdatedAt   time.Time
}

func rateLimitSnapshotContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, 60*time.Second)
}

// LoadRateLimitCounters restores the last durable rate-limit snapshot.
func (s *Store) LoadRateLimitCounters(ctx context.Context) ([]RateLimitCounter, error) {
	queryCtx, cancel := rateLimitSnapshotContext(ctx)
	defer cancel()
	var counters []RateLimitCounter
	err := s.ReadServer(queryCtx, func(q ReadQuerier) error {
		rows, err := q.QueryContext(queryCtx, `SELECT key,count,prev_count,window_start,updated_at FROM rate_limits`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var counter RateLimitCounter
			var windowStart, updatedAt int64
			if err := rows.Scan(&counter.Key, &counter.Count, &counter.Previous, &windowStart, &updatedAt); err != nil {
				return err
			}
			counter.WindowStart = time.Unix(windowStart, 0).UTC()
			counter.UpdatedAt = time.Unix(updatedAt, 0).UTC()
			counters = append(counters, counter)
		}
		return rows.Err()
	})
	return counters, err
}

// SaveRateLimitCounters atomically persists a complete memory snapshot.
func (s *Store) SaveRateLimitCounters(ctx context.Context, counters []RateLimitCounter) error {
	return s.Write(ctx, ServerRole, func(tx *sql.Tx) error {
		now := time.Now().UTC().Unix()
		for _, counter := range counters {
			updatedAt := counter.UpdatedAt.UTC().Unix()
			if updatedAt <= 0 {
				updatedAt = now
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO rate_limits(key,count,prev_count,window_start,updated_at) VALUES(?,?,?,?,?)
				ON CONFLICT(key) DO UPDATE SET count=excluded.count,prev_count=excluded.prev_count,window_start=excluded.window_start,updated_at=excluded.updated_at`,
				counter.Key, counter.Count, counter.Previous, counter.WindowStart.UTC().Unix(), updatedAt)
			if err != nil {
				return err
			}
		}
		retentionSeconds := int64(2 * config.MaxRateLimitWindow)
		_, err := tx.ExecContext(ctx, `DELETE FROM rate_limits WHERE window_start <= ?`, now-retentionSeconds)
		return err
	})
}
