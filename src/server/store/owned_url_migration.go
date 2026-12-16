package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const ownedURLMigrationID = "owned_url_tables_to_users_v1"

type ownedTableSpec struct {
	name    string
	columns []string
}

var ownedURLTables = []ownedTableSpec{
	{name: "urls", columns: []string{"id", "short_code", "long_url", "title", "description", "user_id", "org_id", "custom_code", "password_hash", "expires_at", "visibility", "tags", "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "geo_mode", "geo_countries", "mobile_url", "desktop_url", "tablet_url", "created_at", "updated_at"}},
	{name: "clicks", columns: []string{"id", "url_id", "ip_hash", "country", "city", "user_agent", "referrer", "browser", "os", "device", "is_bot", "clicked_at"}},
	{name: "click_daily_stats", columns: []string{"id", "url_id", "date", "clicks", "unique_ips"}},
	{name: "qr_codes", columns: []string{"id", "url_id", "format", "size", "style", "data", "created_at"}},
}

// migrateOwnedURLTables moves links and their dependent records into the user
// database, where export and deletion can operate on the complete ownership
// boundary. The marker makes a completed copy durable if legacy-table removal
// must be retried on a later start.
func (s *Store) migrateOwnedURLTables(ctx context.Context) error {
	if s == nil || s.serverWriteDB == nil || s.usersWriteDB == nil || s.serverWriteDB == s.usersWriteDB {
		return nil
	}
	var applied string
	err := s.UsersDB.QueryRowContext(ctx, `SELECT id FROM schema_migrations WHERE id=?`, ownedURLMigrationID).Scan(&applied)
	if err == nil {
		return s.dropLegacyOwnedURLTables(ctx)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read owned URL migration marker: %w", err)
	}
	exists, err := s.schemaColumnExists(ctx, s.serverWriteDB, "urls", "id")
	if err != nil {
		return fmt.Errorf("inspect legacy URL table: %w", err)
	}
	if !exists {
		return nil
	}
	for _, column := range []struct{ name, definition string }{
		{"visibility", "TEXT NOT NULL DEFAULT 'public'"},
		{"tags", "TEXT"},
		{"utm_source", "TEXT"},
		{"utm_medium", "TEXT"},
		{"utm_campaign", "TEXT"},
		{"utm_term", "TEXT"},
		{"utm_content", "TEXT"},
		{"geo_mode", "TEXT NOT NULL DEFAULT 'none'"},
		{"geo_countries", "TEXT"},
		{"mobile_url", "TEXT"},
		{"desktop_url", "TEXT"},
		{"tablet_url", "TEXT"},
	} {
		if err := s.EnsureColumn(ctx, s.ServerDB, "urls", column.name, column.definition); err != nil {
			return fmt.Errorf("upgrade legacy URLs for column %s: %w", column.name, err)
		}
	}
	if err := s.WriteUsers(ctx, func(tx *sql.Tx) error {
		for _, table := range []string{"qr_codes", "click_daily_stats", "clicks", "urls"} {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+table); err != nil {
				return fmt.Errorf("clear target %s before migration: %w", table, err)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for _, table := range ownedURLTables {
		present, err := s.schemaColumnExists(ctx, s.serverWriteDB, table.name, "id")
		if err != nil {
			return fmt.Errorf("inspect legacy %s table: %w", table.name, err)
		}
		if !present {
			continue
		}
		if err := s.copyOwnedTable(ctx, table); err != nil {
			return fmt.Errorf("copy legacy %s table: %w", table.name, err)
		}
	}
	if err := s.WriteUsers(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(id,applied_at) VALUES(?,?)`, ownedURLMigrationID, time.Now().UTC())
		return err
	}); err != nil {
		return fmt.Errorf("record owned URL migration: %w", err)
	}
	return s.dropLegacyOwnedURLTables(ctx)
}

func (s *Store) copyOwnedTable(ctx context.Context, table ownedTableSpec) error {
	columns := strings.Join(table.columns, ",")
	placeholders := strings.TrimRight(strings.Repeat("?,", len(table.columns)), ",")
	query := fmt.Sprintf(`SELECT %s FROM %s WHERE id>? ORDER BY id LIMIT ?`, columns, table.name)
	lastID := int64(0)
	for {
		rows, err := s.ServerDB.QueryContext(ctx, query, lastID, 250)
		if err != nil {
			return err
		}
		batch := make([][]any, 0, 250)
		for rows.Next() {
			values := make([]any, len(table.columns))
			dest := make([]any, len(table.columns))
			var id int64
			dest[0] = &id
			for i := 1; i < len(dest); i++ {
				dest[i] = &values[i]
			}
			if err := rows.Scan(dest...); err != nil {
				_ = rows.Close()
				return err
			}
			values[0] = id
			for i, value := range values {
				if bytes, ok := value.([]byte); ok {
					values[i] = append([]byte(nil), bytes...)
				}
			}
			batch = append(batch, values)
			lastID = id
		}
		rowErr := rows.Err()
		closeErr := rows.Close()
		if rowErr != nil || closeErr != nil {
			return errors.Join(rowErr, closeErr)
		}
		if len(batch) == 0 {
			return nil
		}
		insert := fmt.Sprintf(`INSERT INTO %s (%s) VALUES (%s)`, table.name, columns, placeholders)
		if err := s.WriteUsers(ctx, func(tx *sql.Tx) error {
			for _, values := range batch {
				if _, err := tx.ExecContext(ctx, insert, values...); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
}

func (s *Store) dropLegacyOwnedURLTables(ctx context.Context) error {
	for i := len(ownedURLTables) - 1; i >= 0; i-- {
		table := ownedURLTables[i].name
		exists, err := s.schemaColumnExists(ctx, s.serverWriteDB, table, "id")
		if err != nil {
			return fmt.Errorf("inspect legacy %s table for removal: %w", table, err)
		}
		if !exists {
			continue
		}
		if _, err := s.ExecSchemaStatement(ctx, s.ServerDB, `DROP TABLE `+table); err != nil {
			return fmt.Errorf("remove legacy %s table: %w", table, err)
		}
	}
	return nil
}
