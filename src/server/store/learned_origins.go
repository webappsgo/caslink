package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// LatestLearnedOriginScheme returns the scheme from the most recently observed
// trusted proxy host.
func (s *Store) LatestLearnedOriginScheme(ctx context.Context) (string, string, error) {
	var host, scheme string
	err := s.ServerDB.QueryRowContext(ctx, `SELECT host, scheme FROM learned_origins ORDER BY observed_at DESC, host ASC LIMIT 1`).Scan(&host, &scheme)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("read latest learned origin scheme: %w", err)
	}
	return host, scheme, nil
}

// SaveLearnedOriginScheme records a trusted proxy's latest scheme for a host.
func (s *Store) SaveLearnedOriginScheme(ctx context.Context, host, scheme string, observedAt time.Time) error {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" || strings.ContainsAny(host, "/?#@ \t\r\n") {
		return errors.New("invalid learned origin host")
	}
	if scheme != "http" && scheme != "https" {
		return errors.New("invalid learned origin scheme")
	}
	if observedAt.IsZero() {
		return errors.New("learned origin observation time is required")
	}
	observed := observedAt.UTC().Unix()
	query := `INSERT INTO learned_origins (host, first_seen, observed_at, scheme, source) VALUES (?, ?, ?, ?, 'trusted_proxy') ON CONFLICT(host) DO UPDATE SET observed_at=excluded.observed_at, scheme=excluded.scheme, source=excluded.source`
	switch s.driver {
	case "mysql", "mariadb":
		query = `INSERT INTO learned_origins (host, first_seen, observed_at, scheme, source) VALUES (?, ?, ?, ?, 'trusted_proxy') ON DUPLICATE KEY UPDATE observed_at=VALUES(observed_at), scheme=VALUES(scheme), source=VALUES(source)`
	case "sqlserver":
		query = `MERGE learned_origins AS target USING (SELECT ? AS host, ? AS observed_at, ? AS scheme) AS source ON target.host=source.host WHEN MATCHED THEN UPDATE SET observed_at=source.observed_at, scheme=source.scheme, source='trusted_proxy' WHEN NOT MATCHED THEN INSERT (host, first_seen, observed_at, scheme, source) VALUES (source.host, source.observed_at, source.observed_at, source.scheme, 'trusted_proxy');`
	}
	if s.driver == "sqlserver" {
		_, err := s.serverWriteDB.ExecContext(ctx, query, host, observed, scheme)
		if err != nil {
			return fmt.Errorf("save learned origin scheme: %w", err)
		}
		return nil
	}
	_, err := s.serverWriteDB.ExecContext(ctx, query, host, observed, observed, scheme)
	if err != nil {
		return fmt.Errorf("save learned origin scheme: %w", err)
	}
	return nil
}
