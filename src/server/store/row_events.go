package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// RowEvent is the portable, SQL-free representation of one committed row change.
type RowEvent struct {
	Seq           int64          `json:"seq"`
	Idx           int            `json:"idx"`
	Table         string         `json:"table"`
	Op            string         `json:"op"`
	PK            map[string]any `json:"pk"`
	Row           map[string]any `json:"row,omitempty"`
	SchemaVersion string         `json:"schema_version"`
}

// RowEventApplyError identifies the one event that caused a replica batch to fail.
type RowEventApplyError struct {
	Event RowEvent
	Err   error
}

func (e *RowEventApplyError) Error() string {
	return fmt.Sprintf("apply row event table=%s seq=%d idx=%d: %v", e.Event.Table, e.Event.Seq, e.Event.Idx, e.Err)
}

func (e *RowEventApplyError) Unwrap() error { return e.Err }

var rowEventIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// AppendRowEventBatch records a complete transaction's row changes in the same
// transaction as the primary write. The sequence-row update serializes writers
// until the caller commits; events share that sequence and use zero-based idx.
func (s *Store) AppendRowEventBatch(ctx context.Context, tx *sql.Tx, schemaVersion string, changes []RowEvent) ([]RowEvent, error) {
	if s == nil || tx == nil || len(changes) == 0 || strings.TrimSpace(schemaVersion) == "" {
		return nil, errors.New("row event batch requires a store, transaction, schema version and events")
	}
	if !s.ClusterEnabled() {
		return nil, errors.New("row event replication requires a remote cluster primary and Valkey/Redis")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE srv_replication_sequence SET seq=seq+1 WHERE id=1`); err != nil {
		return nil, fmt.Errorf("advance primary commit sequence: %w", err)
	}
	var seq int64
	if err := tx.QueryRowContext(ctx, `SELECT seq FROM srv_replication_sequence WHERE id=1`).Scan(&seq); err != nil {
		return nil, fmt.Errorf("read primary commit sequence: %w", err)
	}
	result := make([]RowEvent, len(changes))
	for idx, change := range changes {
		change.Seq, change.Idx, change.SchemaVersion = seq, idx, schemaVersion
		if err := validateRowEvent(change); err != nil {
			return nil, fmt.Errorf("row event %d: %w", idx, err)
		}
		if change.Op == "upsert" {
			for key, value := range change.Row {
				encoded, err := encodeRowEventValue(value)
				if err != nil {
					return nil, fmt.Errorf("encode row event %d column %q: %w", idx, key, err)
				}
				change.Row[key] = encoded
			}
		}
		for key, value := range change.PK {
			encoded, err := encodeRowEventValue(value)
			if err != nil {
				return nil, fmt.Errorf("encode row event %d primary key %q: %w", idx, key, err)
			}
			change.PK[key] = encoded
		}
		payload, err := json.Marshal(change)
		if err != nil {
			return nil, fmt.Errorf("marshal row event %d: %w", idx, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO srv_replication_outbox(seq,idx,event_json) VALUES(?,?,?)`, seq, idx, string(payload)); err != nil {
			return nil, fmt.Errorf("insert row event %d into outbox: %w", idx, err)
		}
		result[idx] = change
	}
	return result, nil
}

// RowEventBatch reads a committed batch from the primary outbox in idx order.
func (s *Store) RowEventBatch(ctx context.Context, seq int64) (events []RowEvent, err error) {
	if s == nil || s.ServerDB == nil {
		return nil, errors.New("primary store is unavailable")
	}
	rows, err := s.ServerDB.QueryContext(ctx, `SELECT event_json FROM `+serverPhysicalTable(s.driver, "replication_outbox")+` WHERE seq=? ORDER BY idx`, seq)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	for rows.Next() {
		var payload string
		var event RowEvent
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(payload), &event); err != nil {
			return nil, fmt.Errorf("decode row event: %w", err)
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return events, nil
}

// ApplyRowEventBatch applies one contiguous transaction batch atomically to a
// replica and records its cursor in the same transaction for idempotent replay.
func (s *Store) ApplyRowEventBatch(ctx context.Context, role DBRole, events []RowEvent) (err error) {
	if s == nil || len(events) == 0 {
		return errors.New("replica event batch is empty")
	}
	first := events[0]
	for idx, event := range events {
		if event.Seq != first.Seq || event.Idx != idx || event.SchemaVersion != first.SchemaVersion {
			return errors.New("replica event batch must have one sequence, schema version and contiguous indexes")
		}
		if err := validateRowEvent(event); err != nil {
			return fmt.Errorf("row event %d: %w", idx, err)
		}
	}
	db := s.writer(role)
	if db == nil {
		return fmt.Errorf("replica database role %q is unavailable", role)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var lastSeq int64
	err = tx.QueryRowContext(ctx, `SELECT seq FROM replication_applied WHERE id=1`).Scan(&lastSeq)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if first.Seq <= lastSeq {
		return tx.Commit()
	}
	if first.Seq != lastSeq+1 {
		return fmt.Errorf("replication sequence gap: got %d after %d", first.Seq, lastSeq)
	}
	for _, event := range events {
		if err := applyRowEvent(ctx, tx, s.driver, event); err != nil {
			return &RowEventApplyError{Event: event, Err: err}
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO replication_applied(id,seq) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET seq=excluded.seq`, first.Seq); err != nil {
		return fmt.Errorf("advance replica sequence: %w", err)
	}
	return tx.Commit()
}

func validateRowEvent(event RowEvent) error {
	if !rowEventIdentifier.MatchString(event.Table) || event.Table == "" {
		return errors.New("table name is invalid")
	}
	if event.Op != "upsert" && event.Op != "delete" {
		return errors.New("operation must be upsert or delete")
	}
	if len(event.PK) == 0 {
		return errors.New("primary key is required")
	}
	for key := range event.PK {
		if !rowEventIdentifier.MatchString(key) {
			return fmt.Errorf("primary key column %q is invalid", key)
		}
	}
	if event.Op == "upsert" {
		if len(event.Row) == 0 {
			return errors.New("upsert requires a complete row")
		}
		for key := range event.Row {
			if !rowEventIdentifier.MatchString(key) {
				return fmt.Errorf("row column %q is invalid", key)
			}
		}
		for key := range event.PK {
			if _, ok := event.Row[key]; !ok {
				return fmt.Errorf("row omits primary key column %q", key)
			}
		}
	} else if event.Row != nil {
		return errors.New("delete event must omit row")
	}
	if event.SchemaVersion == "" {
		return errors.New("schema version is required")
	}
	return nil
}

func encodeRowEventValue(value any) (any, error) {
	switch v := value.(type) {
	case nil, bool, string:
		return v, nil
	case []byte:
		return base64.RawURLEncoding.EncodeToString(v), nil
	case time.Time:
		return v.UTC().Format(time.RFC3339Nano), nil
	case int:
		return encodeRowEventInteger(int64(v)), nil
	case int8:
		return int64(v), nil
	case int16:
		return int64(v), nil
	case int32:
		return int64(v), nil
	case int64:
		return encodeRowEventInteger(v), nil
	case uint:
		return encodeRowEventUnsigned(uint64(v)), nil
	case uint8:
		return int64(v), nil
	case uint16:
		return int64(v), nil
	case uint32:
		return int64(v), nil
	case uint64:
		return encodeRowEventUnsigned(v), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, errors.New("non-finite numeric value is unsupported")
		}
		return strconv.FormatFloat(v, 'f', -1, 64), nil
	default:
		return nil, fmt.Errorf("unsupported value type %T", value)
	}
}

func encodeRowEventInteger(value int64) any {
	if value > 1<<53 || value < -(1<<53) {
		return strconv.FormatInt(value, 10)
	}
	return value
}

func encodeRowEventUnsigned(value uint64) any {
	if value > 1<<53 {
		return strconv.FormatUint(value, 10)
	}
	return value
}

func applyRowEvent(ctx context.Context, tx *sql.Tx, dialect string, event RowEvent) error {
	if dialect == "sqlite" || dialect == "libsql" || dialect == "turso" {
		event.Table = strings.TrimPrefix(strings.TrimPrefix(event.Table, "srv_"), "usr_")
	}
	columnTypes, err := rowEventColumnTypes(ctx, tx, dialect, event.Table)
	if err != nil {
		return fmt.Errorf("read replica table shape: %w", err)
	}
	if event.Op == "delete" {
		columns := sortedMapKeys(event.PK)
		where := make([]string, len(columns))
		args := make([]any, len(columns))
		for idx, column := range columns {
			value, err := decodeRowEventValue(event.PK[column], columnTypes[column])
			if err != nil {
				return fmt.Errorf("decode primary key column %q: %w", column, err)
			}
			where[idx], args[idx] = quoteRowEventIdentifier(dialect, column)+"=?", value
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM `+quoteRowEventIdentifier(dialect, event.Table)+` WHERE `+strings.Join(where, " AND "), args...)
		return err
	}
	columns := sortedMapKeys(event.Row)
	quoted := make([]string, len(columns))
	placeholders := make([]string, len(columns))
	args := make([]any, len(columns))
	for idx, column := range columns {
		value, err := decodeRowEventValue(event.Row[column], columnTypes[column])
		if err != nil {
			return fmt.Errorf("decode row column %q: %w", column, err)
		}
		quoted[idx], placeholders[idx], args[idx] = quoteRowEventIdentifier(dialect, column), "?", value
	}
	if dialect == "sqlserver" || dialect == "mssql" {
		return applySQLServerRowEvent(ctx, tx, event, columns, quoted, placeholders, args)
	}
	query := `INSERT INTO ` + quoteRowEventIdentifier(dialect, event.Table) + ` (` + strings.Join(quoted, ",") + `) VALUES (` + strings.Join(placeholders, ",") + `)`
	if dialect == "mysql" || dialect == "mariadb" {
		updates := make([]string, len(columns))
		for idx, col := range columns {
			updates[idx] = quoteRowEventIdentifier(dialect, col) + `=VALUES(` + quoteRowEventIdentifier(dialect, col) + `)`
		}
		query += ` ON DUPLICATE KEY UPDATE ` + strings.Join(updates, ",")
	} else {
		keys := sortedMapKeys(event.PK)
		quotedKeys := make([]string, len(keys))
		for idx, key := range keys {
			quotedKeys[idx] = quoteRowEventIdentifier(dialect, key)
		}
		updates := make([]string, 0, len(columns)-len(keys))
		for idx, col := range columns {
			if _, key := event.PK[col]; !key {
				updates = append(updates, quoted[idx]+`=excluded.`+quoted[idx])
			}
		}
		if len(updates) == 0 {
			query += ` ON CONFLICT (` + strings.Join(quotedKeys, ",") + `) DO NOTHING`
		} else {
			query += ` ON CONFLICT (` + strings.Join(quotedKeys, ",") + `) DO UPDATE SET ` + strings.Join(updates, ",")
		}
	}
	_, err = tx.ExecContext(ctx, query, args...)
	return err
}

func applySQLServerRowEvent(ctx context.Context, tx *sql.Tx, event RowEvent, columns, quoted, placeholders []string, args []any) (err error) {
	table := quoteRowEventIdentifier("sqlserver", event.Table)
	if _, err := tx.ExecContext(ctx, `SET IDENTITY_INSERT `+table+` ON`); err != nil {
		return err
	}
	defer func() {
		if _, disableErr := tx.ExecContext(context.WithoutCancel(ctx), `SET IDENTITY_INSERT `+table+` OFF`); disableErr != nil {
			err = errors.Join(err, disableErr)
		}
	}()
	keys := sortedMapKeys(event.PK)
	match := make([]string, len(keys))
	for idx, key := range keys {
		match[idx] = `target.` + quoteRowEventIdentifier("sqlserver", key) + `=source.` + quoteRowEventIdentifier("sqlserver", key)
	}
	sourceValues := make([]string, len(columns))
	for idx := range columns {
		sourceValues[idx] = placeholders[idx] + ` AS ` + quoted[idx]
	}
	updates := make([]string, 0, len(columns)-len(keys))
	for idx, col := range columns {
		if _, key := event.PK[col]; !key {
			updates = append(updates, `target.`+quoted[idx]+`=source.`+quoted[idx])
		}
	}
	insertValues := make([]string, len(columns))
	for idx := range columns {
		insertValues[idx] = `source.` + quoted[idx]
	}
	insert := `INSERT (` + strings.Join(quoted, ",") + `) VALUES (` + strings.Join(insertValues, ",") + `)`
	query := `MERGE ` + table + ` WITH (HOLDLOCK) AS target USING (SELECT ` + strings.Join(sourceValues, ",") + `) AS source ON ` + strings.Join(match, ` AND `)
	if len(updates) > 0 {
		query += ` WHEN MATCHED THEN UPDATE SET ` + strings.Join(updates, ",")
	}
	query += ` WHEN NOT MATCHED THEN ` + insert + `;`
	_, err = tx.ExecContext(ctx, query, args...)
	return err
}

func rowEventColumnTypes(ctx context.Context, tx *sql.Tx, dialect, table string) (result map[string]string, err error) {
	query := ""
	switch dialect {
	case "sqlite", "libsql", "turso", "":
		query = `PRAGMA table_info(` + quoteRowEventIdentifier("sqlite", table) + `)`
	case "postgres", "postgresql":
		query = `SELECT column_name,data_type FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=?`
	case "mysql", "mariadb":
		query = `SELECT column_name,data_type FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=?`
	case "sqlserver", "mssql":
		query = `SELECT column_name,data_type FROM information_schema.columns WHERE table_schema=SCHEMA_NAME() AND table_name=?`
	default:
		return nil, fmt.Errorf("unsupported replica driver %q", dialect)
	}
	var rows *sql.Rows
	if strings.HasPrefix(query, "PRAGMA") {
		rows, err = tx.QueryContext(ctx, query)
	} else {
		rows, err = tx.QueryContext(ctx, query, table)
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	columns := make(map[string]string)
	for rows.Next() {
		var name, dataType string
		if strings.HasPrefix(query, "PRAGMA") {
			var ordinal, notNull int
			var defaultValue, primaryKey any
			if err := rows.Scan(&ordinal, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				return nil, err
			}
		} else if err := rows.Scan(&name, &dataType); err != nil {
			return nil, err
		}
		columns[name] = strings.ToLower(dataType)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(columns) == 0 {
		return nil, fmt.Errorf("replica table %q does not exist or has no columns", table)
	}
	return columns, nil
}

func decodeRowEventValue(value any, dataType string) (any, error) {
	text, isText := value.(string)
	if !isText {
		return value, nil
	}
	if isRowEventBinaryType(dataType) {
		decoded, err := base64.RawURLEncoding.DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("invalid base64url binary value: %w", err)
		}
		return decoded, nil
	}
	if isRowEventIntegerType(dataType) {
		if strings.Contains(dataType, "unsigned") {
			value, err := strconv.ParseUint(text, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid unsigned integer value")
			}
			return value, nil
		}
		value, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid integer value")
		}
		return value, nil
	}
	return text, nil
}

func isRowEventBinaryType(dataType string) bool {
	for _, marker := range []string{"blob", "binary", "bytea", "image"} {
		if strings.Contains(dataType, marker) {
			return true
		}
	}
	return false
}

func isRowEventIntegerType(dataType string) bool {
	for _, marker := range []string{"int", "serial"} {
		if strings.Contains(dataType, marker) {
			return true
		}
	}
	return false
}

func sortedMapKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func quoteRowEventIdentifier(dialect, identifier string) string {
	if dialect == "mysql" || dialect == "mariadb" {
		return "`" + identifier + "`"
	}
	if dialect == "sqlserver" || dialect == "mssql" {
		return "[" + identifier + "]"
	}
	return `"` + identifier + `"`
}

func serverPhysicalTable(dialect, table string) string {
	switch dialect {
	case "postgres", "postgresql", "mysql", "mariadb", "sqlserver", "mssql":
		return "srv_" + table
	default:
		return table
	}
}
