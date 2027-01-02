package store

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/webappsgo/caslink/src/logger"
)

type sqliteMirror struct {
	store   *Store
	raw     *sql.DB
	path    string
	writeMu sync.Mutex
	syncing atomic.Bool
	dirtyMu sync.RWMutex
	dirty   map[string]struct{}
}

var ErrMirrorSyncInProgress = errors.New("database mirror synchronization is in progress")

const databaseDegradedMessage = "Database degraded: the remote database is unreachable (connection failure); running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns."
const databaseDegradedErrorMessage = "database degraded: the remote database is unreachable (connection failure); running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns"

func DatabaseDegradedMessage() string { return databaseDegradedMessage }

type mirrorRowSnapshot struct {
	values map[string]any
	json   string
}

type mirrorTableSnapshot struct {
	table   mirrorTable
	columns []string
	primary []string
	rows    map[string]mirrorRowSnapshot
}

func openSQLiteMirror(path string, clusterDatabase bool, serverObserver, usersObserver *dbMetricsObserver) (*sqliteMirror, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("create SQLite mirror directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("secure SQLite mirror directory: %w", err)
	}
	serverDB, err := openSQLiteMirrorRole(path, ServerRole, serverObserver)
	if err != nil {
		return nil, err
	}
	usersDB, err := openSQLiteMirrorRole(path, UsersRole, usersObserver)
	if err != nil {
		return nil, errors.Join(err, serverDB.Close())
	}
	raw, err := openSQLite(path)
	if err != nil {
		return nil, errors.Join(err, serverDB.Close(), usersDB.Close())
	}
	if err := os.Chmod(path, 0600); err != nil {
		return nil, errors.Join(fmt.Errorf("secure SQLite mirror file: %w", err), raw.Close(), serverDB.Close(), usersDB.Close())
	}
	mirrorStore := &Store{
		serverWriteDB:   serverDB,
		usersWriteDB:    usersDB,
		serverReadDB:    serverDB,
		usersReadDB:     usersDB,
		driver:          "sqlite",
		clusterDatabase: clusterDatabase,
		cacheFallback:   new(int32),
		metrics:         []*dbMetricsObserver{serverObserver, usersObserver},
	}
	mirrorStore.ServerDB = &DBAccess{store: mirrorStore, role: ServerRole}
	mirrorStore.UsersDB = &DBAccess{store: mirrorStore, role: UsersRole}
	mirror := &sqliteMirror{store: mirrorStore, raw: raw, path: path, dirty: make(map[string]struct{})}
	schemaCtx, cancelSchema := schemaOperationContext(context.Background())
	if err := mirror.createMetadataSchema(schemaCtx); err != nil {
		cancelSchema()
		return nil, errors.Join(err, mirror.Close())
	}
	cancelSchema()
	if err := mirrorStore.InitSchema(); err != nil {
		return nil, errors.Join(fmt.Errorf("initialize SQLite mirror schema: %w", err), mirror.Close())
	}
	return mirror, nil
}

func (m *sqliteMirror) Close() error {
	if m == nil {
		return nil
	}
	var err error
	if m.raw != nil {
		err = errors.Join(err, m.raw.Close())
	}
	if m.store != nil {
		if m.store.serverWriteDB != nil {
			err = errors.Join(err, m.store.serverWriteDB.Close())
		}
		if m.store.usersWriteDB != nil {
			err = errors.Join(err, m.store.usersWriteDB.Close())
		}
	}
	return err
}

func (s *Store) HasMirror() bool { return s != nil && s.mirror != nil }

func (s *Store) MirrorSyncing() bool { return s != nil && s.mirror != nil && s.mirror.syncing.Load() }

func (m *sqliteMirror) HasUsableSnapshot(ctx context.Context) bool {
	if m == nil || m.raw == nil {
		return false
	}
	tables, err := m.tables(ctx)
	if err != nil || len(tables) == 0 {
		return false
	}
	for _, table := range tables {
		if strings.EqualFold(table.name, "rate_limits") {
			continue
		}
		cached, cacheErr := m.Cached(ctx, table.physical)
		if cacheErr != nil || !cached {
			return false
		}
	}
	return true
}

func (s *Store) SyncMirror(ctx context.Context) error {
	if !s.HasMirror() {
		return nil
	}
	m := s.mirror
	if !s.Degraded() {
		m.writeMu.Lock()
		err := m.syncChangedFrom(ctx, s)
		m.writeMu.Unlock()
		return err
	}
	conflicts, replayed, err := m.replayJournal(ctx, s)
	s.mirrorConflictCount.Add(int64(conflicts))
	s.mirrorReplayCount.Add(int64(replayed))
	if err != nil {
		return err
	}
	for {
		m.writeMu.Lock()
		pending, countErr := m.journalCount(ctx)
		if countErr != nil {
			m.writeMu.Unlock()
			return countErr
		}
		if pending > 0 {
			m.writeMu.Unlock()
			moreConflicts, moreReplayed, replayErr := m.replayJournal(ctx, s)
			s.mirrorConflictCount.Add(int64(moreConflicts))
			s.mirrorReplayCount.Add(int64(moreReplayed))
			if replayErr != nil {
				return replayErr
			}
			continue
		}
		m.syncing.Store(true)
		syncErr := m.SyncFrom(ctx, s)
		recovered := false
		if syncErr == nil {
			if since := s.degradedSince.Swap(0); since > 0 {
				s.mirrorOutageNanos.Store(time.Since(time.Unix(0, since)).Nanoseconds())
			}
			recovered = s.degraded.Swap(false)
		}
		m.syncing.Store(false)
		m.writeMu.Unlock()
		if syncErr != nil {
			return syncErr
		}
		if recovered {
			s.degradedAuditRecorded.Store(false)
			s.degradedCallbackOnce.Store(false)
			s.logMirrorRecovery(ctx, int(s.mirrorConflictCount.Load()))
		}
		return nil
	}
}

type mirrorJournalEntry struct {
	sequence      int64
	table         string
	rowKey        string
	operation     string
	rowData       string
	baseUpdatedAt sql.NullString
	baseRow       sql.NullString
}

func (m *sqliteMirror) journalCount(ctx context.Context) (int, error) {
	var count int
	if err := m.raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count SQLite mirror journal: %w", err)
	}
	return count, nil
}

func (m *sqliteMirror) nextJournalEntry(ctx context.Context) (mirrorJournalEntry, bool, error) {
	var entry mirrorJournalEntry
	err := m.raw.QueryRowContext(ctx, `SELECT seq,table_name,row_key,op,row_data,base_updated_at,base_row FROM mirror_journal ORDER BY seq LIMIT 1`).Scan(&entry.sequence, &entry.table, &entry.rowKey, &entry.operation, &entry.rowData, &entry.baseUpdatedAt, &entry.baseRow)
	if errors.Is(err, sql.ErrNoRows) {
		return mirrorJournalEntry{}, false, nil
	}
	if err != nil {
		return mirrorJournalEntry{}, false, fmt.Errorf("read SQLite mirror journal: %w", err)
	}
	return entry, true, nil
}

func (m *sqliteMirror) replayJournal(ctx context.Context, source *Store) (int, int, error) {
	conflicts := 0
	replayed := 0
	for {
		entry, exists, err := m.nextJournalEntry(ctx)
		if err != nil || !exists {
			return conflicts, replayed, err
		}
		conflict, err := m.replayEntry(ctx, source, entry)
		if err != nil {
			return conflicts, replayed, err
		}
		if conflict {
			conflicts++
		} else {
			replayed++
		}
	}
}

func (m *sqliteMirror) replayEntry(ctx context.Context, source *Store, entry mirrorJournalEntry) (bool, error) {
	var role DBRole
	var logical string
	switch {
	case strings.HasPrefix(entry.table, "srv_"):
		role, logical = ServerRole, strings.TrimPrefix(entry.table, "srv_")
	case strings.HasPrefix(entry.table, "usr_"):
		role, logical = UsersRole, strings.TrimPrefix(entry.table, "usr_")
	default:
		return false, fmt.Errorf("invalid mirrored table name %q", entry.table)
	}
	if !schemaIdentifierPattern.MatchString(logical) {
		return false, fmt.Errorf("invalid mirrored table name %q", entry.table)
	}
	columns, primary, err := m.tableColumns(ctx, entry.table)
	if err != nil {
		return false, err
	}
	if len(primary) == 0 {
		return false, fmt.Errorf("mirrored table %s has no primary key", entry.table)
	}
	kinds, err := m.columnKinds(ctx, entry.table)
	if err != nil {
		return false, err
	}
	keyValues, err := decodeMirrorMap(entry.rowKey, kinds)
	if err != nil {
		return false, fmt.Errorf("decode mirror journal key for %s: %w", entry.table, err)
	}
	rowData, err := decodeMirrorMap(entry.rowData, kinds)
	if entry.operation != "delete" && err != nil {
		return false, fmt.Errorf("decode mirror journal row for %s: %w", entry.table, err)
	}
	baseRow, err := decodeMirrorMap(entry.baseRow.String, kinds)
	if entry.baseRow.Valid && err != nil {
		return false, fmt.Errorf("decode mirror journal base row for %s: %w", entry.table, err)
	}
	tx, err := source.writer(role).BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin remote mirror replay transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	remote, found, err := readJournalTargetRow(ctx, tx, logical, columns, primary, keyValues, kinds)
	if err != nil {
		return false, fmt.Errorf("read remote row for mirror replay %s: %w", entry.table, err)
	}
	resultAlreadyPresent := entry.operation == "delete" && !found
	if found && entry.operation != "delete" {
		resultAlreadyPresent = mirrorRowsEqual(remote.values, rowData)
	}
	if resultAlreadyPresent {
		if err := tx.Commit(); err != nil {
			return false, fmt.Errorf("commit idempotent mirror replay check: %w", err)
		}
		return false, m.removeJournalEntry(ctx, entry.sequence)
	}
	baseMatches := !found && entry.operation == "insert"
	if found && entry.operation != "insert" {
		if hasColumn(columns, "updated_at") {
			remoteValue := remote.values[findColumn(columns, "updated_at")]
			baseMatches = (!entry.baseUpdatedAt.Valid && remoteValue == nil) || (entry.baseUpdatedAt.Valid && remoteValue != nil && mirrorTimestampEqual(fmt.Sprint(remoteValue), entry.baseUpdatedAt.String))
		} else if entry.baseRow.Valid {
			baseMatches = mirrorRowsEqual(remote.values, baseRow)
		}
	}
	conflict := !baseMatches
	if !conflict {
		if err := applyJournalRow(ctx, tx, logical, entry.operation, columns, primary, keyValues, rowData); err != nil {
			return false, fmt.Errorf("apply mirror journal row to %s: %w", entry.table, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit remote mirror replay: %w", err)
	}
	if conflict {
		localDetails := rowData
		if localDetails == nil {
			localDetails = baseRow
		}
		if err := source.recordMirrorConflict(ctx, entry.table, entry.rowKey, entry.operation, localDetails, remote.values, found); err != nil {
			return true, err
		}
	}
	return conflict, m.removeJournalEntry(ctx, entry.sequence)
}

func readJournalTargetRow(ctx context.Context, tx *sql.Tx, table string, columns, primary []string, key map[string]any, kinds map[string]string) (mirrorRowSnapshot, bool, error) {
	columnSQL := strings.Join(columns, ",")
	where, args := primaryWhere(primary, key)
	values := make([]any, len(columns))
	destinations := make([]any, len(columns))
	for i := range values {
		destinations[i] = &values[i]
	}
	err := tx.QueryRowContext(ctx, `SELECT `+columnSQL+` FROM `+table+` WHERE `+where, args...).Scan(destinations...)
	if errors.Is(err, sql.ErrNoRows) {
		return mirrorRowSnapshot{}, false, nil
	}
	if err != nil {
		return mirrorRowSnapshot{}, false, err
	}
	row := make(map[string]any, len(columns))
	for i, column := range columns {
		normalized, err := normalizeRemoteMirrorValue(values[i], kinds[strings.ToLower(column)])
		if err != nil {
			return mirrorRowSnapshot{}, false, fmt.Errorf("normalize remote column %s: %w", column, err)
		}
		row[column] = normalized
	}
	encoded, err := json.Marshal(row)
	return mirrorRowSnapshot{values: row, json: string(encoded)}, true, err
}

func normalizeRemoteMirrorValue(value any, kind string) (any, error) {
	if timestamp, ok := value.(time.Time); ok {
		return timestamp.UTC().Format(time.RFC3339Nano), nil
	}
	bytes, ok := value.([]byte)
	if !ok {
		return cloneSQLValue(value), nil
	}
	kind = strings.ToUpper(kind)
	switch {
	case strings.Contains(kind, "BLOB"):
		return append([]byte(nil), bytes...), nil
	case strings.Contains(kind, "INT"):
		parsed, err := strconv.ParseInt(string(bytes), 10, 64)
		if err != nil {
			return nil, err
		}
		return parsed, nil
	case strings.Contains(kind, "REAL"), strings.Contains(kind, "FLOAT"), strings.Contains(kind, "DOUBLE"), strings.Contains(kind, "NUMERIC"), strings.Contains(kind, "DECIMAL"):
		parsed, err := strconv.ParseFloat(string(bytes), 64)
		if err != nil {
			return nil, err
		}
		return parsed, nil
	default:
		return string(bytes), nil
	}
}

func mirrorRowsEqual(left, right map[string]any) bool {
	if len(left) != len(right) {
		return false
	}
	for column, leftValue := range left {
		rightValue, exists := right[column]
		if !exists {
			return false
		}
		if isMirrorTimestampColumn(column) && leftValue != nil && rightValue != nil && mirrorTimestampEqual(fmt.Sprint(leftValue), fmt.Sprint(rightValue)) {
			continue
		}
		if leftBytes, ok := leftValue.([]byte); ok {
			rightBytes, rightOK := rightValue.([]byte)
			if !rightOK || !bytes.Equal(leftBytes, rightBytes) {
				return false
			}
			continue
		}
		if !reflect.DeepEqual(leftValue, rightValue) {
			return false
		}
	}
	return true
}

func isMirrorTimestampColumn(column string) bool {
	name := strings.ToLower(column)
	return name == "timestamp" || strings.HasSuffix(name, "_at") || strings.HasSuffix(name, "_time") || strings.HasSuffix(name, "_date")
}

func mirrorTimestampEqual(left, right string) bool {
	leftTime, leftOK := parseMirrorTimestamp(left)
	rightTime, rightOK := parseMirrorTimestamp(right)
	if leftOK && rightOK {
		return leftTime.Equal(rightTime)
	}
	return left == right
}

func parseMirrorTimestamp(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05", "2006-01-02"} {
		parsed, err := time.Parse(layout, value)
		if err == nil {
			return parsed.UTC(), true
		}
	}
	return time.Time{}, false
}

func primaryWhere(primary []string, values map[string]any) (string, []any) {
	parts := make([]string, len(primary))
	args := make([]any, len(primary))
	for i, column := range primary {
		parts[i] = column + " = ?"
		args[i] = values[column]
	}
	return strings.Join(parts, " AND "), args
}

func applyJournalRow(ctx context.Context, tx *sql.Tx, table, operation string, columns, primary []string, key, values map[string]any) error {
	where, keyArgs := primaryWhere(primary, key)
	switch operation {
	case "delete":
		_, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE `+where, keyArgs...)
		return err
	case "insert":
		columnSQL := strings.Join(columns, ",")
		placeholders := strings.TrimRight(strings.Repeat("?,", len(columns)), ",")
		args := make([]any, len(columns))
		for i, column := range columns {
			args[i] = values[column]
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO `+table+` (`+columnSQL+`) VALUES (`+placeholders+`)`, args...)
		return err
	case "update":
		primarySet := make(map[string]struct{}, len(primary))
		for _, column := range primary {
			primarySet[column] = struct{}{}
		}
		var assignments []string
		var args []any
		for _, column := range columns {
			if _, isPrimary := primarySet[column]; isPrimary {
				continue
			}
			assignments = append(assignments, column+" = ?")
			args = append(args, values[column])
		}
		if len(assignments) == 0 {
			return nil
		}
		args = append(args, keyArgs...)
		_, err := tx.ExecContext(ctx, `UPDATE `+table+` SET `+strings.Join(assignments, ",")+` WHERE `+where, args...)
		return err
	default:
		return fmt.Errorf("unsupported mirror journal operation %q", operation)
	}
}

func (m *sqliteMirror) removeJournalEntry(ctx context.Context, sequence int64) error {
	if _, err := m.raw.ExecContext(ctx, `DELETE FROM mirror_journal WHERE seq = ?`, sequence); err != nil {
		return fmt.Errorf("remove committed mirror journal entry %d: %w", sequence, err)
	}
	return nil
}

func (s *Store) recordMirrorConflict(ctx context.Context, table, rowKey, operation string, local, remote map[string]any, remoteFound bool) error {
	if s.auditLogger == nil {
		return nil
	}
	localUpdated := rowUpdatedAt(local)
	remoteUpdated := ""
	if remoteFound {
		remoteUpdated = rowUpdatedAt(remote)
	}
	details := map[string]string{"table": table, "row_key": rowKey, "operation": operation, "local_updated_at": localUpdated, "remote_updated_at": remoteUpdated}
	return s.appendMirrorAudit(ctx, logger.AuditEvent{
		Event: "db.sync_conflict", Category: "database", Severity: "warning", Result: "conflict",
		Source: "scheduler", Actor: logger.AuditActor{Type: "system"},
		Target:  &logger.AuditTarget{Type: "database_table", ID: table},
		Details: details,
	}, details)
}

func rowUpdatedAt(row map[string]any) string {
	for column, value := range row {
		if strings.EqualFold(column, "updated_at") && value != nil {
			return fmt.Sprint(value)
		}
	}
	return ""
}

func hasColumn(columns []string, name string) bool { return findColumn(columns, name) != "" }

func findColumn(columns []string, name string) string {
	for _, column := range columns {
		if strings.EqualFold(column, name) {
			return column
		}
	}
	return ""
}

func (m *sqliteMirror) columnKinds(ctx context.Context, physical string) (map[string]string, error) {
	rows, err := m.raw.QueryContext(ctx, `PRAGMA table_info("`+strings.ReplaceAll(physical, `"`, `""`)+`")`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	kinds := make(map[string]string)
	for rows.Next() {
		var cid, notNull, primaryPosition int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryPosition); err != nil {
			return nil, err
		}
		kinds[strings.ToLower(name)] = strings.ToUpper(kind)
	}
	return kinds, rows.Err()
}

func decodeMirrorMap(raw string, kinds map[string]string) (map[string]any, error) {
	if strings.TrimSpace(raw) == "" || strings.TrimSpace(raw) == "null" {
		return nil, nil
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	var values map[string]any
	if err := decoder.Decode(&values); err != nil {
		return nil, err
	}
	for key, value := range values {
		switch typed := value.(type) {
		case json.Number:
			if integer, err := typed.Int64(); err == nil {
				values[key] = integer
			} else if decimal, err := typed.Float64(); err == nil {
				values[key] = decimal
			}
		case string:
			if strings.Contains(kinds[strings.ToLower(key)], "BLOB") {
				decoded, err := base64.StdEncoding.DecodeString(typed)
				if err != nil {
					return nil, fmt.Errorf("decode blob column %s: %w", key, err)
				}
				values[key] = decoded
			}
		}
	}
	return values, nil
}

func (s *Store) logMirrorRecovery(ctx context.Context, conflicts int) {
	slog.Info("Database connection recovered, mirror synced")
	if s.auditLogger != nil {
		outage, replayed, conflictCount := s.MirrorRecoveryStats()
		details := map[string]any{"outage_duration_seconds": outage.Seconds(), "replayed_writes": replayed, "conflicts": conflictCount}
		if conflictCount == 0 && conflicts > 0 {
			details["conflicts"] = conflicts
		}
		err := s.appendMirrorAudit(ctx, logger.AuditEvent{
			Event: "db.recovered", Category: "database", Severity: "info", Result: "success",
			Source: "scheduler", Actor: logger.AuditActor{Type: "system"},
			Details: details,
		}, details)
		if err != nil {
			slog.Error("append database recovery audit event failed", "error", err)
		}
	}
}

func (s *Store) appendMirrorAudit(ctx context.Context, event logger.AuditEvent, details any) error {
	if s == nil || s.auditLogger == nil || s.serverWriteDB == nil {
		return nil
	}
	auditID, err := s.auditLogger.AppendAudit(event)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(map[string]any{"audit_id": auditID, "source": "scheduler", "details": details})
	if err != nil {
		return err
	}
	targetType, targetID := "", ""
	if event.Target != nil {
		targetType, targetID = event.Target.Type, event.Target.ID
	}
	success := 0
	if event.Result == "success" {
		success = 1
	}
	insert := func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO audit_log (timestamp,level,category,action,actor_type,actor_id,actor_ip,target_type,target_id,details,success) VALUES (?,?,?,?,?,?,?,?,?,?,?)`, time.Now().UTC().Unix(), event.Severity, event.Category, event.Event, event.Actor.Type, event.Actor.ID, event.Actor.IP, targetType, targetID, string(encoded), success)
		return err
	}
	if s.Degraded() {
		if err := s.Write(ctx, ServerRole, insert); err != nil {
			return fmt.Errorf("write degraded audit row to SQLite mirror: %w", err)
		}
		return nil
	}
	tx, err := s.serverWriteDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin audit database mirror transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := insert(tx); err != nil {
		return fmt.Errorf("write audit database mirror row: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit audit database mirror row: %w", err)
	}
	if s.mirror != nil {
		s.mirror.writeMu.Lock()
		if err := s.mirror.syncTable(ctx, s, mirrorTable{role: ServerRole, name: "audit_log", physical: "srv_audit_log"}); err != nil {
			s.mirror.writeMu.Unlock()
			return fmt.Errorf("refresh mirrored audit log: %w", err)
		}
		s.mirror.writeMu.Unlock()
	}
	return nil
}

func (s *Store) MirrorRecoveryStats() (time.Duration, int, int) {
	if s == nil {
		return 0, 0, 0
	}
	return time.Duration(s.mirrorOutageNanos.Load()), int(s.mirrorReplayCount.Load()), int(s.mirrorConflictCount.Load())
}

func (m *sqliteMirror) writeDegraded(ctx context.Context, role DBRole, opts *sql.TxOptions, observer *dbMetricsObserver, writeSnapshot uint64, fn func(*sql.Tx) error) error {
	if role != ServerRole && role != UsersRole {
		return fmt.Errorf("unsupported database role %q", role)
	}
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	if m.syncing.Load() {
		return ErrMirrorSyncInProgress
	}
	tx, err := m.store.writer(role).BeginTx(ctx, opts)
	if err != nil {
		return fmt.Errorf("begin degraded SQLite mirror transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	before, err := m.snapshotRole(ctx, tx, role)
	if err != nil {
		return fmt.Errorf("snapshot degraded SQLite mirror rows: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	for _, logicalName := range observer.writtenSince(writeSnapshot) {
		physical := string(rolePrefix(role)) + logicalName
		oldTable, ok := before[physical]
		if !ok {
			return fmt.Errorf("cannot journal degraded write to unknown table %s", physical)
		}
		if len(oldTable.primary) == 0 {
			return fmt.Errorf("cannot journal degraded write to table without a primary key: %s", physical)
		}
		newTable, err := m.snapshotTable(ctx, tx, oldTable.table, oldTable.columns, oldTable.primary)
		if err != nil {
			return fmt.Errorf("snapshot degraded SQLite table %s after write: %w", physical, err)
		}
		if err := m.appendRowChanges(ctx, tx, oldTable, newTable); err != nil {
			return fmt.Errorf("journal degraded SQLite table %s: %w", physical, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit degraded SQLite mirror transaction: %w", err)
	}
	return nil
}

func rolePrefix(role DBRole) string {
	if role == UsersRole {
		return "usr_"
	}
	return "srv_"
}

func (m *sqliteMirror) snapshotRole(ctx context.Context, tx *sql.Tx, role DBRole) (map[string]mirrorTableSnapshot, error) {
	prefix := rolePrefix(role)
	rows, err := tx.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name LIKE ? ORDER BY name`, prefix+"%")
	if err != nil {
		return nil, err
	}
	var tables []mirrorTable
	for rows.Next() {
		var physical string
		if err := rows.Scan(&physical); err != nil {
			_ = rows.Close()
			return nil, err
		}
		name := strings.TrimPrefix(physical, prefix)
		if name == "" || strings.EqualFold(name, "rate_limits") {
			continue
		}
		tables = append(tables, mirrorTable{role: role, name: name, physical: physical})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	snapshots := make(map[string]mirrorTableSnapshot, len(tables))
	for _, table := range tables {
		columns, primary, err := m.tableColumns(ctx, table.physical)
		if err != nil {
			return nil, err
		}
		snapshot, err := m.snapshotTable(ctx, tx, table, columns, primary)
		if err != nil {
			return nil, err
		}
		snapshots[table.physical] = snapshot
	}
	return snapshots, nil
}

func (m *sqliteMirror) tableColumns(ctx context.Context, physical string) ([]string, []string, error) {
	rows, err := m.raw.QueryContext(ctx, `PRAGMA table_info("`+strings.ReplaceAll(physical, `"`, `""`)+`")`)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	type primaryColumn struct {
		position int
		name     string
	}
	var columns []string
	var primary []primaryColumn
	for rows.Next() {
		var cid, notNull, primaryPosition int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryPosition); err != nil {
			return nil, nil, err
		}
		columns = append(columns, name)
		if primaryPosition > 0 {
			primary = append(primary, primaryColumn{position: primaryPosition, name: name})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	sort.Slice(primary, func(i, j int) bool { return primary[i].position < primary[j].position })
	primaryNames := make([]string, len(primary))
	for i := range primary {
		primaryNames[i] = primary[i].name
	}
	return columns, primaryNames, nil
}

func (m *sqliteMirror) snapshotTable(ctx context.Context, tx *sql.Tx, table mirrorTable, columns, primary []string) (mirrorTableSnapshot, error) {
	snapshot := mirrorTableSnapshot{table: table, columns: columns, primary: primary, rows: make(map[string]mirrorRowSnapshot)}
	if len(columns) == 0 {
		return snapshot, errors.New("table has no columns")
	}
	quoted := make([]string, len(columns))
	for i, column := range columns {
		quoted[i] = `"` + strings.ReplaceAll(column, `"`, `""`) + `"`
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+strings.Join(quoted, ",")+` FROM "`+strings.ReplaceAll(table.physical, `"`, `""`)+`"`)
	if err != nil {
		return snapshot, err
	}
	destinations := make([]any, len(columns))
	values := make([]any, len(columns))
	for i := range values {
		destinations[i] = &values[i]
	}
	for rows.Next() {
		if err := rows.Scan(destinations...); err != nil {
			_ = rows.Close()
			return snapshot, err
		}
		row := make(map[string]any, len(columns))
		for i, column := range columns {
			row[column] = cloneSQLValue(values[i])
		}
		key := make(map[string]any, len(primary))
		for _, column := range primary {
			key[column] = row[column]
		}
		keyJSON, err := json.Marshal(key)
		if err != nil {
			_ = rows.Close()
			return snapshot, err
		}
		rowJSON, err := json.Marshal(row)
		if err != nil {
			_ = rows.Close()
			return snapshot, err
		}
		snapshot.rows[string(keyJSON)] = mirrorRowSnapshot{values: row, json: string(rowJSON)}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return snapshot, err
	}
	return snapshot, rows.Close()
}

func cloneSQLValue(value any) any {
	if bytes, ok := value.([]byte); ok {
		return append([]byte(nil), bytes...)
	}
	if timestamp, ok := value.(time.Time); ok {
		return timestamp.UTC().Format(time.RFC3339Nano)
	}
	return value
}

func (m *sqliteMirror) appendRowChanges(ctx context.Context, tx *sql.Tx, before, after mirrorTableSnapshot) error {
	keys := make(map[string]struct{}, len(before.rows)+len(after.rows))
	for key := range before.rows {
		keys[key] = struct{}{}
	}
	for key := range after.rows {
		keys[key] = struct{}{}
	}
	writtenAt := time.Now().UTC().Format(time.RFC3339Nano)
	for key := range keys {
		base, hadBase := before.rows[key]
		result, hasResult := after.rows[key]
		if hadBase && hasResult && base.json == result.json {
			continue
		}
		operation := "update"
		rowData := "null"
		if !hadBase {
			operation = "insert"
		} else if !hasResult {
			operation = "delete"
		} else {
			encoded, err := json.Marshal(result.values)
			if err != nil {
				return err
			}
			rowData = string(encoded)
		}
		if operation == "insert" {
			encoded, err := json.Marshal(result.values)
			if err != nil {
				return err
			}
			rowData = string(encoded)
		}
		var baseUpdated any
		var baseRow any
		if hadBase {
			baseRow = base.json
			for column, value := range base.values {
				if strings.EqualFold(column, "updated_at") && value != nil {
					baseUpdated = fmt.Sprint(value)
					break
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO mirror_journal (table_name,row_key,op,row_data,base_updated_at,base_row,written_at) VALUES (?,?,?,?,?,?,?)`, before.table.physical, key, operation, rowData, baseUpdated, baseRow, writtenAt); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Degraded() bool { return s != nil && s.degraded.Load() }

func (s *Store) enterDegraded(err error) {
	if s == nil || !s.degraded.CompareAndSwap(false, true) {
		return
	}
	s.degradedSince.Store(time.Now().UTC().UnixNano())
	s.mirrorReplayCount.Store(0)
	s.mirrorConflictCount.Store(0)
	slog.Error(databaseDegradedMessage)
	s.recordMirrorDegradedAudit()
	if err == nil {
		err = errors.New(databaseDegradedErrorMessage)
	}
	s.dispatchDatabaseDegraded(err)
}

func (s *Store) recordMirrorDegradedAudit() {
	if s == nil || s.auditLogger == nil || !s.degradedAuditRecorded.CompareAndSwap(false, true) {
		return
	}
	details := map[string]string{"reason": "remote database unreachable; local SQLite mirror active"}
	if err := s.appendMirrorAudit(context.Background(), logger.AuditEvent{
		Event: "db.degraded", Category: "database", Severity: "error", Result: "failure",
		Source: "scheduler", Actor: logger.AuditActor{Type: "system"},
		Details: details,
	}, details); err != nil {
		s.degradedAuditRecorded.Store(false)
		slog.Error("append database degraded audit event failed", "error", err)
	}
}

func isRemoteConnectionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, sql.ErrConnDone) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}
	var networkError net.Error
	if errors.As(err, &networkError) {
		return true
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{"connection refused", "connection reset", "connection timed out", "network is unreachable", "no route to host", "broken pipe", "server closed the connection", "database is closed", "could not connect", "dial tcp"} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func (s *Store) refreshMirrorAfterWrite(ctx context.Context, role DBRole, query string) {
	if s == nil || s.mirror == nil {
		return
	}
	matches := sqlTablePattern.FindAllStringSubmatch(query, -1)
	seen := make(map[string]struct{}, len(matches))
	for _, match := range matches {
		if len(match) != 2 {
			continue
		}
		name := strings.Trim(match[1], `"`+"`[]")
		name = strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(name), "srv_"), "usr_")
		if name == "" || name == "rate_limits" {
			continue
		}
		physical := "srv_" + name
		if role == UsersRole {
			physical = "usr_" + name
		}
		if _, ok := seen[physical]; ok {
			continue
		}
		seen[physical] = struct{}{}
		s.mirror.writeMu.Lock()
		err := s.mirror.syncTable(ctx, s, mirrorTable{role: role, name: name, physical: physical})
		if err != nil {
			if deleteErr := s.mirror.clearTable(ctx, physical); deleteErr != nil {
				s.mirror.markDirty(physical)
			}
			slog.Warn("remote database write succeeded but SQLite mirror refresh failed", "table", physical)
		}
		s.mirror.writeMu.Unlock()
	}
}

func (m *sqliteMirror) createMetadataSchema(ctx context.Context) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, watermark TEXT NOT NULL DEFAULT '')`,
		`CREATE TABLE IF NOT EXISTS mirror_journal (seq INTEGER PRIMARY KEY AUTOINCREMENT, table_name TEXT NOT NULL, row_key TEXT NOT NULL, op TEXT NOT NULL CHECK (op IN ('insert','update','delete')), row_data TEXT NOT NULL, base_updated_at TEXT, base_row TEXT, written_at TEXT NOT NULL)`,
	}
	for _, statement := range statements {
		if _, err := m.raw.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("initialize SQLite mirror metadata: %w", err)
		}
	}
	return nil
}

func (m *sqliteMirror) SyncFrom(ctx context.Context, source *Store) error {
	if m == nil || m.raw == nil || source == nil {
		return errors.New("SQLite mirror and source store are required")
	}
	tables, err := m.tables(ctx)
	if err != nil {
		return err
	}
	for _, table := range tables {
		if strings.EqualFold(table.name, "rate_limits") {
			continue
		}
		if err := m.syncTable(ctx, source, table); err != nil {
			return fmt.Errorf("sync mirror table %s: %w", table.physical, err)
		}
	}
	return nil
}

func (m *sqliteMirror) syncChangedFrom(ctx context.Context, source *Store) error {
	if m == nil || m.raw == nil || source == nil {
		return errors.New("SQLite mirror and source store are required")
	}
	tables, err := m.tables(ctx)
	if err != nil {
		return err
	}
	for _, table := range tables {
		if strings.EqualFold(table.name, "rate_limits") {
			continue
		}
		if err := m.syncChangedTable(ctx, source, table); err != nil {
			return fmt.Errorf("sync changed mirror table %s: %w", table.physical, err)
		}
	}
	return nil
}

func (m *sqliteMirror) syncChangedTable(ctx context.Context, source *Store, table mirrorTable) error {
	columns, primary, err := m.tableColumns(ctx, table.physical)
	if err != nil {
		return err
	}
	kinds, err := m.columnKinds(ctx, table.physical)
	if err != nil {
		return err
	}
	if len(primary) == 0 || !hasColumn(columns, "updated_at") {
		return m.syncTable(ctx, source, table)
	}
	var watermark string
	err = m.raw.QueryRowContext(ctx, `SELECT watermark FROM cache_meta WHERE table_name = ?`, table.physical).Scan(&watermark)
	if errors.Is(err, sql.ErrNoRows) || err == nil && watermark == "" {
		return m.syncTable(ctx, source, table)
	}
	if err != nil {
		return fmt.Errorf("read mirror watermark: %w", err)
	}

	sourceTx, err := source.reader(table.role).BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return fmt.Errorf("begin source snapshot: %w", err)
	}
	defer func() { _ = sourceTx.Rollback() }()
	quotedColumns := quoteMirrorIdentifiers(columns)
	updatedAt := `"` + strings.ReplaceAll(findColumn(columns, "updated_at"), `"`, `""`) + `"`
	changedRows, err := sourceTx.QueryContext(ctx, `SELECT `+strings.Join(quotedColumns, ",")+` FROM `+table.name+` WHERE `+updatedAt+` >= ?`, watermark)
	if err != nil {
		return fmt.Errorf("read changed source rows: %w", err)
	}
	changed := make([]map[string]any, 0)
	values := make([]any, len(columns))
	destinations := make([]any, len(columns))
	for i := range values {
		destinations[i] = &values[i]
	}
	for changedRows.Next() {
		if err := changedRows.Scan(destinations...); err != nil {
			_ = changedRows.Close()
			return err
		}
		row := make(map[string]any, len(columns))
		for i, column := range columns {
			row[column] = cloneSQLValue(values[i])
		}
		changed = append(changed, row)
	}
	if err := errors.Join(changedRows.Err(), changedRows.Close()); err != nil {
		return fmt.Errorf("read changed source rows: %w", err)
	}

	keyColumns := quoteMirrorIdentifiers(primary)
	remoteRows, err := sourceTx.QueryContext(ctx, `SELECT `+strings.Join(keyColumns, ",")+` FROM `+table.name)
	if err != nil {
		return fmt.Errorf("read source keys: %w", err)
	}
	remoteKeys := make(map[string]struct{})
	keyValues := make([]any, len(primary))
	keyDestinations := make([]any, len(primary))
	for i := range keyValues {
		keyDestinations[i] = &keyValues[i]
	}
	for remoteRows.Next() {
		if err := remoteRows.Scan(keyDestinations...); err != nil {
			_ = remoteRows.Close()
			return err
		}
		key := make(map[string]any, len(primary))
		for i, column := range primary {
			normalized, err := normalizeRemoteMirrorValue(keyValues[i], kinds[strings.ToLower(column)])
			if err != nil {
				_ = remoteRows.Close()
				return fmt.Errorf("normalize source key %s: %w", column, err)
			}
			key[column] = normalized
		}
		encoded, err := json.Marshal(key)
		if err != nil {
			_ = remoteRows.Close()
			return err
		}
		remoteKeys[string(encoded)] = struct{}{}
	}
	if err := errors.Join(remoteRows.Err(), remoteRows.Close()); err != nil {
		return fmt.Errorf("read source keys: %w", err)
	}
	var currentMax any
	if err := sourceTx.QueryRowContext(ctx, `SELECT MAX(`+updatedAt+`) FROM `+table.name).Scan(&currentMax); err != nil {
		return fmt.Errorf("read source update watermark: %w", err)
	}
	if err := sourceTx.Commit(); err != nil {
		return fmt.Errorf("finish source snapshot: %w", err)
	}

	tx, err := m.raw.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin changed mirror transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys = ON`); err != nil {
		return fmt.Errorf("defer mirror foreign keys during sync: %w", err)
	}
	if err := upsertMirrorRows(ctx, tx, table.physical, columns, primary, changed); err != nil {
		return err
	}
	localRows, err := tx.QueryContext(ctx, `SELECT `+strings.Join(keyColumns, ",")+` FROM "`+strings.ReplaceAll(table.physical, `"`, `""`)+`"`)
	if err != nil {
		return fmt.Errorf("read local mirror keys: %w", err)
	}
	localKeys := make([]map[string]any, 0)
	for localRows.Next() {
		if err := localRows.Scan(keyDestinations...); err != nil {
			_ = localRows.Close()
			return err
		}
		key := make(map[string]any, len(primary))
		for i, column := range primary {
			key[column] = cloneSQLValue(keyValues[i])
		}
		encoded, err := json.Marshal(key)
		if err != nil {
			_ = localRows.Close()
			return err
		}
		if _, exists := remoteKeys[string(encoded)]; !exists {
			localKeys = append(localKeys, key)
		}
	}
	if err := errors.Join(localRows.Err(), localRows.Close()); err != nil {
		return fmt.Errorf("read local mirror keys: %w", err)
	}
	where := strings.Join(primaryWhereColumns(primary), " AND ")
	for _, key := range localKeys {
		_, args := primaryWhere(primary, key)
		if _, err := tx.ExecContext(ctx, `DELETE FROM "`+strings.ReplaceAll(table.physical, `"`, `""`)+`" WHERE `+where, args...); err != nil {
			return fmt.Errorf("remove deleted source row: %w", err)
		}
	}
	if currentMax != nil {
		watermark = mirrorWatermark(currentMax)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO cache_meta (table_name,synced_at,watermark) VALUES (?,?,?) ON CONFLICT(table_name) DO UPDATE SET synced_at=excluded.synced_at,watermark=excluded.watermark`, table.physical, time.Now().UTC().Format(time.RFC3339Nano), watermark); err != nil {
		return fmt.Errorf("update changed mirror freshness metadata: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit changed mirror sync: %w", err)
	}
	m.dirtyMu.Lock()
	delete(m.dirty, table.physical)
	m.dirtyMu.Unlock()
	return nil
}

func mirrorWatermark(value any) string {
	value = cloneSQLValue(value)
	if bytes, ok := value.([]byte); ok {
		return string(bytes)
	}
	return fmt.Sprint(value)
}

func quoteMirrorIdentifiers(identifiers []string) []string {
	quoted := make([]string, len(identifiers))
	for i, identifier := range identifiers {
		quoted[i] = `"` + strings.ReplaceAll(identifier, `"`, `""`) + `"`
	}
	return quoted
}

func primaryWhereColumns(primary []string) []string {
	columns := quoteMirrorIdentifiers(primary)
	for i := range columns {
		columns[i] += " = ?"
	}
	return columns
}

func upsertMirrorRows(ctx context.Context, tx *sql.Tx, table string, columns, primary []string, rows []map[string]any) error {
	quotedColumns := quoteMirrorIdentifiers(columns)
	quotedTable := `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
	placeholders := strings.TrimRight(strings.Repeat("?,", len(columns)), ",")
	primarySet := make(map[string]struct{}, len(primary))
	for _, column := range primary {
		primarySet[strings.ToLower(column)] = struct{}{}
	}
	var updates []string
	for _, column := range columns {
		if _, isPrimary := primarySet[strings.ToLower(column)]; !isPrimary {
			quoted := `"` + strings.ReplaceAll(column, `"`, `""`) + `"`
			updates = append(updates, quoted+`=excluded.`+quoted)
		}
	}
	query := `INSERT INTO ` + quotedTable + ` (` + strings.Join(quotedColumns, ",") + `) VALUES (` + placeholders + `) ON CONFLICT (` + strings.Join(quoteMirrorIdentifiers(primary), ",") + `) `
	if len(updates) == 0 {
		query += `DO NOTHING`
	} else {
		query += `DO UPDATE SET ` + strings.Join(updates, ",")
	}
	for _, row := range rows {
		args := make([]any, len(columns))
		for i, column := range columns {
			args[i] = row[column]
		}
		if _, err := tx.ExecContext(ctx, query, args...); err != nil {
			return fmt.Errorf("apply changed row to mirror %s: %w", table, err)
		}
	}
	return nil
}

type mirrorTable struct {
	role     DBRole
	name     string
	physical string
}

func (m *sqliteMirror) tables(ctx context.Context) ([]mirrorTable, error) {
	rows, err := m.raw.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('cache_meta','mirror_journal') ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list SQLite mirror tables: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var tables []mirrorTable
	for rows.Next() {
		var physical string
		if err := rows.Scan(&physical); err != nil {
			return nil, fmt.Errorf("read SQLite mirror table list: %w", err)
		}
		var role DBRole
		var name string
		switch {
		case strings.HasPrefix(physical, "srv_"):
			role, name = ServerRole, strings.TrimPrefix(physical, "srv_")
		case strings.HasPrefix(physical, "usr_"):
			role, name = UsersRole, strings.TrimPrefix(physical, "usr_")
		default:
			continue
		}
		tables = append(tables, mirrorTable{role: role, name: name, physical: physical})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read SQLite mirror table list: %w", err)
	}
	return tables, nil
}

func (m *sqliteMirror) syncTable(ctx context.Context, source *Store, table mirrorTable) error {
	columns, err := m.columns(ctx, table.physical)
	if err != nil {
		return err
	}
	if len(columns) == 0 {
		return errors.New("table has no columns")
	}
	quoted := make([]string, len(columns))
	placeholders := make([]string, len(columns))
	for i, column := range columns {
		quoted[i] = `"` + strings.ReplaceAll(column, `"`, `""`) + `"`
		placeholders[i] = "?"
	}
	rows, err := source.reader(table.role).QueryContext(ctx, `SELECT `+strings.Join(quoted, ",")+` FROM `+table.name)
	if err != nil {
		return fmt.Errorf("read source table: %w", err)
	}
	defer func() { _ = rows.Close() }()
	tx, err := m.raw.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin local mirror table transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys = ON`); err != nil {
		return fmt.Errorf("defer mirror foreign keys during sync: %w", err)
	}
	quotedTable := `"` + strings.ReplaceAll(table.physical, `"`, `""`) + `"`
	if _, err := tx.ExecContext(ctx, `DELETE FROM `+quotedTable); err != nil {
		return fmt.Errorf("clear local mirror table: %w", err)
	}
	statement, err := tx.PrepareContext(ctx, `INSERT INTO `+quotedTable+` (`+strings.Join(quoted, ",")+`) VALUES (`+strings.Join(placeholders, ",")+`)`)
	if err != nil {
		return fmt.Errorf("prepare local mirror insert: %w", err)
	}
	defer func() { _ = statement.Close() }()
	values := make([]any, len(columns))
	destinations := make([]any, len(columns))
	for i := range values {
		destinations[i] = &values[i]
	}
	updatedAtIndex := -1
	for i, column := range columns {
		if strings.EqualFold(column, "updated_at") {
			updatedAtIndex = i
			break
		}
	}
	var watermark string
	for rows.Next() {
		if err := rows.Scan(destinations...); err != nil {
			return fmt.Errorf("scan source row: %w", err)
		}
		for i := range values {
			values[i] = cloneSQLValue(values[i])
		}
		if _, err := statement.ExecContext(ctx, values...); err != nil {
			return fmt.Errorf("write local mirror row: %w", err)
		}
		if updatedAtIndex >= 0 && values[updatedAtIndex] != nil {
			candidate := fmt.Sprint(values[updatedAtIndex])
			if candidate > watermark {
				watermark = candidate
			}
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read source rows: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close source rows: %w", err)
	}
	syncedAt := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `INSERT INTO cache_meta (table_name,synced_at,watermark) VALUES (?,?,?) ON CONFLICT(table_name) DO UPDATE SET synced_at=excluded.synced_at,watermark=excluded.watermark`, table.physical, syncedAt, watermark); err != nil {
		return fmt.Errorf("update mirror freshness metadata: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit local mirror table transaction: %w", err)
	}
	m.dirtyMu.Lock()
	delete(m.dirty, table.physical)
	m.dirtyMu.Unlock()
	return nil
}

func (m *sqliteMirror) markDirty(physical string) {
	m.dirtyMu.Lock()
	m.dirty[physical] = struct{}{}
	m.dirtyMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := m.raw.ExecContext(ctx, `DELETE FROM cache_meta WHERE table_name = ?`, physical); err != nil {
		slog.Error("failed to invalidate stale SQLite mirror metadata", "table", physical)
	}
}

func (m *sqliteMirror) clearTable(ctx context.Context, physical string) error {
	if !schemaIdentifierPattern.MatchString(physical) {
		return errors.New("invalid SQLite mirror table name")
	}
	tx, err := m.raw.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM "`+physical+`"`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM cache_meta WHERE table_name = ?`, physical); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	m.dirtyMu.Lock()
	delete(m.dirty, physical)
	m.dirtyMu.Unlock()
	return nil
}

func (m *sqliteMirror) columns(ctx context.Context, physical string) ([]string, error) {
	rows, err := m.raw.QueryContext(ctx, `PRAGMA table_info("`+strings.ReplaceAll(physical, `"`, `""`)+`")`)
	if err != nil {
		return nil, fmt.Errorf("inspect SQLite mirror table %s: %w", physical, err)
	}
	defer func() { _ = rows.Close() }()
	var columns []string
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, fmt.Errorf("read SQLite mirror columns for %s: %w", physical, err)
		}
		columns = append(columns, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read SQLite mirror columns for %s: %w", physical, err)
	}
	return columns, nil
}

func (m *sqliteMirror) Fresh(ctx context.Context, physical string, maxAge time.Duration) (bool, error) {
	m.dirtyMu.RLock()
	_, dirty := m.dirty[physical]
	m.dirtyMu.RUnlock()
	if dirty {
		return false, nil
	}
	var syncedAt string
	err := m.raw.QueryRowContext(ctx, `SELECT synced_at FROM cache_meta WHERE table_name = ?`, physical).Scan(&syncedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	synced, err := time.Parse(time.RFC3339Nano, syncedAt)
	if err != nil {
		return false, fmt.Errorf("parse mirror sync timestamp for %s: %w", physical, err)
	}
	return time.Since(synced) <= maxAge, nil
}

func (m *sqliteMirror) Cached(ctx context.Context, physical string) (bool, error) {
	var present int
	err := m.raw.QueryRowContext(ctx, `SELECT 1 FROM cache_meta WHERE table_name = ?`, physical).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) readMirrorIfFresh(ctx context.Context, role DBRole, query string) *sql.DB {
	if s == nil || s.mirror == nil || !s.mirrorActive.Load() || role != ServerRole && role != UsersRole {
		return nil
	}
	matches := sqlTablePattern.FindAllStringSubmatch(query, -1)
	if len(matches) == 0 {
		return nil
	}
	for _, match := range matches {
		if len(match) != 2 {
			return nil
		}
		name := strings.Trim(match[1], `"`+"`[]")
		name = strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(name), "srv_"), "usr_")
		if name == "" || name == "rate_limits" {
			return nil
		}
		physical := "srv_" + name
		if role == UsersRole {
			physical = "usr_" + name
		}
		fresh, err := s.mirror.Fresh(ctx, physical, s.mirrorMaxAge)
		if s.degraded.Load() {
			fresh, err = s.mirror.Cached(ctx, physical)
		}
		if err != nil || !fresh {
			return nil
		}
	}
	return s.mirror.store.reader(role)
}

func (s *Store) queryRowContext(ctx context.Context, role DBRole, query string, args ...any) *sql.Row {
	if db := s.readMirrorIfFresh(ctx, role, query); db != nil {
		return db.QueryRowContext(ctx, query, args...)
	}
	reader := s.reader(role)
	if s.mirrorActive.Load() {
		if err := reader.PingContext(ctx); err != nil && isRemoteConnectionError(err) {
			s.enterDegraded(err)
			if db := s.readMirrorIfFresh(ctx, role, query); db != nil {
				return db.QueryRowContext(ctx, query, args...)
			}
		}
	}
	return reader.QueryRowContext(ctx, query, args...)
}

type mirrorReadQuerier struct {
	store *Store
	role  DBRole
}

func (q mirrorReadQuerier) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if db := q.store.readMirrorIfFresh(ctx, q.role, query); db != nil {
		return db.QueryContext(ctx, query, args...)
	}
	rows, err := q.store.reader(q.role).QueryContext(ctx, query, args...)
	if err != nil && isRemoteConnectionError(err) && q.store.mirrorActive.Load() {
		q.store.enterDegraded(err)
		if db := q.store.readMirrorIfFresh(ctx, q.role, query); db != nil {
			return db.QueryContext(ctx, query, args...)
		}
	}
	return rows, err
}

func (q mirrorReadQuerier) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return q.store.queryRowContext(ctx, q.role, query, args...)
}
