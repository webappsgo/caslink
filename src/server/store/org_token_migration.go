package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

const legacyOrgTokenMigrationID = "legacy_org_tokens_to_tokens_v1"

type legacyOrgToken struct {
	tokenHash string
}

// migrateLegacyOrgTokens retires legacy organization credentials before the
// creator-linked table is removed. The legacy schema lacks required token
// expiry and display metadata, so its hashes cannot become compliant tokens.
func (s *Store) migrateLegacyOrgTokens(ctx context.Context) error {
	if s == nil || s.usersWriteDB == nil {
		return errors.New("users database is unavailable")
	}

	var applied string
	err := s.UsersDB.QueryRowContext(ctx, `SELECT id FROM schema_migrations WHERE id=?`, legacyOrgTokenMigrationID).Scan(&applied)
	if err == nil {
		return s.dropLegacyOrgTokenTable(ctx)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read organization token migration marker: %w", err)
	}

	exists, err := s.schemaColumnExists(ctx, s.usersWriteDB, "org_tokens", "id")
	if err != nil {
		return fmt.Errorf("inspect legacy organization token table: %w", err)
	}
	if !exists {
		return s.recordLegacyOrgTokenMigration(ctx)
	}

	rows, err := s.UsersDB.QueryContext(ctx, `SELECT token_hash FROM org_tokens ORDER BY id`)
	if err != nil {
		return fmt.Errorf("read legacy organization tokens: %w", err)
	}
	var legacyTokens []legacyOrgToken
	for rows.Next() {
		var token legacyOrgToken
		if err := rows.Scan(&token.tokenHash); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan legacy organization token: %w", err)
		}
		legacyTokens = append(legacyTokens, token)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate legacy organization tokens: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close legacy organization tokens: %w", err)
	}

	retired := 0
	if err := s.WriteUsers(ctx, func(tx *sql.Tx) error {
		for _, legacy := range legacyTokens {
			var existing string
			err := tx.QueryRowContext(ctx, `SELECT token_hash FROM tokens WHERE token_hash=?`, legacy.tokenHash).Scan(&existing)
			if err == nil {
				continue
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("check legacy organization token hash: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO revoked_tokens(token_hash,token_prefix,revoked_at) VALUES(?,?,?) ON CONFLICT(token_hash) DO NOTHING`, legacy.tokenHash, "", time.Now().UTC()); err != nil {
				return fmt.Errorf("retire legacy organization token: %w", err)
			}
			retired++
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(id,applied_at) VALUES(?,?)`, legacyOrgTokenMigrationID, time.Now().UTC())
		return err
	}); err != nil {
		return fmt.Errorf("retire legacy organization tokens: %w", err)
	}
	if err := s.dropLegacyOrgTokenTable(ctx); err != nil {
		return err
	}
	if retired > 0 {
		slog.Warn("legacy organization tokens were revoked during migration; create replacement tokens", "count", retired)
	}
	return nil
}

func (s *Store) recordLegacyOrgTokenMigration(ctx context.Context) error {
	return s.WriteUsers(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(id,applied_at) VALUES(?,?)`, legacyOrgTokenMigrationID, time.Now().UTC())
		return err
	})
}

func (s *Store) dropLegacyOrgTokenTable(ctx context.Context) error {
	exists, err := s.schemaColumnExists(ctx, s.usersWriteDB, "org_tokens", "id")
	if err != nil {
		return fmt.Errorf("inspect legacy organization token table before removal: %w", err)
	}
	if !exists {
		return nil
	}
	if _, err := s.usersWriteDB.ExecContext(ctx, `DROP TABLE org_tokens`); err != nil {
		return fmt.Errorf("remove retired legacy organization token table: %w", err)
	}
	return nil
}
