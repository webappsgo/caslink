package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"modernc.org/sqlite"
)

// ClusterExportCount reports the verified standalone row count for one table.
type ClusterExportCount struct {
	Table string `json:"table"`
	Rows  int64  `json:"rows"`
}

type ClusterCountCheckError struct {
	Table    string
	Expected int64
	Imported int64
}

func (e *ClusterCountCheckError) Error() string {
	return fmt.Sprintf("count check failed for %s: source=%d imported=%d", e.Table, e.Expected, e.Imported)
}

var clusterExportExcluded = map[string]bool{
	"srv_nodes":               true,
	"srv_cluster_join_tokens": true,
	"srv_cluster_state":       true,
	"srv_outbox":              true,
	"srv_replica_acks":        true,
	"srv_config":              true,
	"srv_config_meta":         true,
	"srv_secrets":             true,
	"config":                  true,
	"config_meta":             true,
}

func clusterExportContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, 30*time.Second)
}

// ExportClusterRows copies registered server and user tables from one
// serializable shared-database snapshot into a fresh pair of local SQLite DBs.
func (s *Store) ExportClusterRows(ctx context.Context, destination *Store, oldKey, newKey []byte) ([]ClusterExportCount, error) {
	return s.ExportClusterSnapshot(ctx, destination, oldKey, newKey, nil)
}

// ExportClusterSnapshot keeps exported table rows and caller-selected shared
// file rows inside the same source read transaction.
func (s *Store) ExportClusterSnapshot(ctx context.Context, destination *Store, oldKey, newKey []byte, readFiles func(context.Context, *sql.Tx, string) error) ([]ClusterExportCount, error) {
	if s == nil || destination == nil || !s.usesRemoteClusterDatabase() || destination.driver != "sqlite" || destination.serverWriteDB == nil || destination.usersWriteDB == nil {
		return nil, errors.New("cluster export requires a remote source and local SQLite destination")
	}
	if len(oldKey) != appcrypto.KeySize || len(newKey) != appcrypto.KeySize {
		return nil, errors.New("cluster export encryption keys must be 32 bytes")
	}
	exportCtx, cancelExport := clusterExportContext(ctx)
	defer cancelExport()
	source, err := s.serverWriteDB.BeginTx(exportCtx, &sql.TxOptions{Isolation: sql.LevelSerializable, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin shared database snapshot: %w", err)
	}
	defer func() { _ = source.Rollback() }()

	registry, err := sqliteRoleRegistry(exportCtx, destination)
	if err != nil {
		return nil, fmt.Errorf("read standalone table registry: %w", err)
	}
	sourceDialect := s.driver
	if _, ok := s.serverWriteDB.Driver().(*sqlite.Driver); ok {
		sourceDialect = "sqlite"
	}
	if readFiles != nil {
		if err := readFiles(exportCtx, source, sourceDialect); err != nil {
			return nil, fmt.Errorf("read shared export files from snapshot: %w", err)
		}
	}
	tables, err := sourceClusterTables(exportCtx, source, sourceDialect)
	if err != nil {
		return nil, fmt.Errorf("read shared table registry: %w", err)
	}
	result := make([]ClusterExportCount, 0, len(tables))
	roleTx := map[DBRole]*sql.Tx{}
	rollback := func() {
		for _, tx := range roleTx {
			_ = tx.Rollback()
		}
	}
	defer rollback()

	for _, physical := range tables {
		if !rowEventIdentifier.MatchString(physical) {
			return nil, fmt.Errorf("shared table name %q is not a supported identifier", physical)
		}
		if clusterExportExcluded[physical] {
			continue
		}
		role, logical, ok := localTableForPhysical(physical, registry)
		if !ok {
			return nil, fmt.Errorf("shared table %q is absent from standalone table registry", physical)
		}
		tx := roleTx[role]
		if tx == nil {
			tx, err = destination.writer(role).BeginTx(exportCtx, nil)
			if err != nil {
				return nil, fmt.Errorf("begin standalone %s transaction: %w", role, err)
			}
			if _, err := tx.ExecContext(exportCtx, `PRAGMA defer_foreign_keys=ON`); err != nil {
				return nil, fmt.Errorf("defer standalone foreign keys: %w", err)
			}
			roleTx[role] = tx
		}
		count, copyErr := copyClusterTable(exportCtx, source, tx, sourceDialect, physical, logical, oldKey, newKey)
		if copyErr != nil {
			return nil, fmt.Errorf("copy shared table %q: %w", physical, copyErr)
		}
		result = append(result, ClusterExportCount{Table: logical, Rows: count})
	}
	for role, tx := range roleTx {
		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("commit standalone %s export: %w", role, err)
		}
		delete(roleTx, role)
	}
	if err := source.Commit(); err != nil {
		return nil, fmt.Errorf("finish shared database snapshot: %w", err)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Table < result[j].Table })
	return result, nil
}

func sqliteRoleRegistry(ctx context.Context, st *Store) (map[string]DBRole, error) {
	registry := make(map[string]DBRole)
	for _, item := range []struct {
		role DBRole
		db   *sql.DB
	}{{ServerRole, st.writer(ServerRole)}, {UsersRole, st.writer(UsersRole)}} {
		rows, err := item.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				_ = rows.Close()
				return nil, err
			}
			registry[name] = item.role
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	return registry, nil
}

func sourceClusterTables(ctx context.Context, tx *sql.Tx, dialect string) ([]string, error) {
	var query string
	switch dialect {
	case "sqlite":
		query = `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`
	case "postgres", "postgresql":
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE' AND (table_name LIKE 'srv!_%' ESCAPE '!' OR table_name LIKE 'usr!_%' ESCAPE '!') ORDER BY table_name`
	case "mysql", "mariadb":
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE' AND (table_name LIKE 'srv!_%' ESCAPE '!' OR table_name LIKE 'usr!_%' ESCAPE '!') ORDER BY table_name`
	case "sqlserver", "mssql":
		query = `SELECT t.name FROM sys.tables t JOIN sys.schemas s ON s.schema_id=t.schema_id WHERE s.name='dbo' AND (t.name LIKE 'srv[_]%' OR t.name LIKE 'usr[_]%') ORDER BY t.name`
	default:
		return nil, fmt.Errorf("unsupported shared database driver %q", dialect)
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

func localTableForPhysical(physical string, registry map[string]DBRole) (DBRole, string, bool) {
	if role, ok := registry[physical]; ok {
		return role, physical, true
	}
	prefix := "srv_"
	role := ServerRole
	if strings.HasPrefix(physical, "usr_") {
		prefix, role = "usr_", UsersRole
	} else if !strings.HasPrefix(physical, prefix) {
		return "", "", false
	}
	if registeredRole, ok := registry[physical]; ok && registeredRole == role {
		return role, physical, true
	}
	logical := strings.TrimPrefix(physical, prefix)
	registeredRole, ok := registry[logical]
	return role, logical, ok && registeredRole == role
}

func copyClusterTable(ctx context.Context, source, destination *sql.Tx, dialect, physical, logical string, oldKey, newKey []byte) (int64, error) {
	quotedSource := quoteRowEventIdentifier(dialect, physical)
	if dialect == "sqlserver" || dialect == "mssql" {
		quotedSource = "[dbo]." + quotedSource
	}
	var sourceCount int64
	if err := source.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+quotedSource).Scan(&sourceCount); err != nil {
		return 0, fmt.Errorf("read source count: %w", err)
	}
	columns, err := sourceClusterColumns(ctx, source, dialect, physical)
	if err != nil {
		return 0, fmt.Errorf("read source columns: %w", err)
	}
	if len(columns) == 0 {
		return 0, errors.New("source table has no columns")
	}
	quotedSelectColumns := make([]string, len(columns))
	for idx, column := range columns {
		if !rowEventIdentifier.MatchString(column) {
			return 0, fmt.Errorf("invalid column name %q", column)
		}
		quotedSelectColumns[idx] = quoteRowEventIdentifier(dialect, column)
	}
	rows, err := source.QueryContext(ctx, `SELECT `+strings.Join(quotedSelectColumns, ",")+` FROM `+quotedSource)
	if err != nil {
		return 0, err
	}
	quotedInsertColumns := make([]string, len(columns))
	placeholders := make([]string, len(columns))
	for idx, column := range columns {
		if !rowEventIdentifier.MatchString(column) {
			_ = rows.Close()
			return 0, fmt.Errorf("invalid column name %q", column)
		}
		quotedInsertColumns[idx] = quoteRowEventIdentifier("sqlite", column)
		placeholders[idx] = "?"
	}
	if _, err := destination.ExecContext(ctx, `DELETE FROM `+quoteRowEventIdentifier("sqlite", logical)); err != nil {
		_ = rows.Close()
		return 0, err
	}
	insert := `INSERT INTO ` + quoteRowEventIdentifier("sqlite", logical) + ` (` + strings.Join(quotedInsertColumns, ",") + `) VALUES (` + strings.Join(placeholders, ",") + `)`
	values := make([]any, len(columns))
	pointers := make([]any, len(columns))
	var count int64
	for idx := range values {
		pointers[idx] = &values[idx]
	}
	for rows.Next() {
		if err := rows.Scan(pointers...); err != nil {
			_ = rows.Close()
			return 0, err
		}
		for idx, value := range values {
			plain, ok := value.(string)
			if raw, rawOK := value.([]byte); rawOK {
				plain, ok = string(raw), true
			}
			if !ok || !strings.HasPrefix(plain, "enc:v1:") {
				continue
			}
			decoded, err := config.DecryptSecretValue(oldKey, plain)
			if err != nil {
				_ = rows.Close()
				return 0, err
			}
			resealed, err := appcrypto.EncryptGCM(newKey, []byte(decoded))
			if err != nil {
				_ = rows.Close()
				return 0, err
			}
			if _, rawOK := value.([]byte); rawOK {
				values[idx] = []byte("enc:v1:" + resealed)
			} else {
				values[idx] = "enc:v1:" + resealed
			}
		}
		if _, err := destination.ExecContext(ctx, insert, values...); err != nil {
			_ = rows.Close()
			return 0, err
		}
		count++
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	var imported int64
	if err := destination.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+quoteRowEventIdentifier("sqlite", logical)).Scan(&imported); err != nil {
		return 0, err
	}
	if count != sourceCount || imported != sourceCount {
		return 0, &ClusterCountCheckError{Table: logical, Expected: sourceCount, Imported: imported}
	}
	return imported, nil
}

func sourceClusterColumns(ctx context.Context, tx *sql.Tx, dialect, table string) ([]string, error) {
	var query string
	var args []any
	switch dialect {
	case "sqlite":
		query = `PRAGMA table_info(` + quoteRowEventIdentifier(dialect, table) + `)`
	case "postgres", "postgresql":
		query = `SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=? ORDER BY ordinal_position`
		args = []any{table}
	case "mysql", "mariadb":
		query = `SELECT column_name FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? ORDER BY ordinal_position`
		args = []any{table}
	case "sqlserver", "mssql":
		query = `SELECT c.name FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id JOIN sys.schemas s ON s.schema_id=t.schema_id WHERE s.name='dbo' AND t.name=? ORDER BY c.column_id`
		args = []any{table}
	default:
		return nil, fmt.Errorf("unsupported shared database driver %q", dialect)
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	columns := make([]string, 0)
	for rows.Next() {
		var name string
		if dialect == "sqlite" {
			var cid, notNull, primaryKey int
			var kind, defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
				return nil, err
			}
		} else if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return columns, rows.Close()
}
