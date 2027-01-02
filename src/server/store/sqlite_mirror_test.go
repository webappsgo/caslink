package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/logger"
)

func TestSQLiteMirrorSyncsRoleTablesAndFreshness(t *testing.T) {
	dir := t.TempDir()
	serverObserver := &dbMetricsObserver{role: "server"}
	usersObserver := &dbMetricsObserver{role: "users"}
	source, err := openSQLiteMirror(filepath.Join(dir, "remote", "primary.db"), true, serverObserver, usersObserver)
	if err != nil {
		t.Fatalf("open remote schema source: %v", err)
	}
	defer func() { _ = source.Close() }()
	if _, err := source.store.ServerDB.Exec(`INSERT INTO app_secrets (name,value,version,updated_at) VALUES (?,?,?,?)`, "mirror-test", "enc:v1:test", 1, "2026-12-26T00:00:00Z"); err != nil {
		t.Fatalf("insert source secret: %v", err)
	}
	mirror, err := openSQLiteMirror(filepath.Join(dir, "mirror", "cache.db"), true, serverObserver, usersObserver)
	if err != nil {
		t.Fatalf("open SQLite mirror: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if mirror.HasUsableSnapshot(ctx) {
		t.Fatal("new mirror reports a usable snapshot before its first sync")
	}
	if err := mirror.SyncFrom(ctx, source.store); err != nil {
		t.Fatalf("sync SQLite mirror: %v", err)
	}
	if !mirror.HasUsableSnapshot(ctx) {
		t.Fatal("fully synced mirror does not report a usable snapshot")
	}
	source.store.mirror = mirror
	source.store.mirrorMaxAge = time.Hour
	source.store.mirrorActive.Store(true)
	if err := source.store.Write(ctx, ServerRole, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value = ?, updated_at = ? WHERE name = ?`, "enc:v1:updated", "2026-12-26T00:00:01Z", "mirror-test")
		return err
	}); err != nil {
		t.Fatalf("update remote secret: %v", err)
	}
	if _, err := source.store.serverWriteDB.ExecContext(ctx, `UPDATE srv_app_secrets SET value = ?, updated_at = ? WHERE name = ?`, "enc:v1:incremental", "2026-12-26T00:00:02Z", "mirror-test"); err != nil {
		t.Fatalf("update remote secret outside Store write path: %v", err)
	}
	if err := source.store.SyncMirror(ctx); err != nil {
		t.Fatalf("incrementally reconcile remote secret: %v", err)
	}
	var syncedValue string
	if err := mirror.store.ServerDB.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, "mirror-test").Scan(&syncedValue); err != nil {
		t.Fatalf("read incrementally synced secret: %v", err)
	}
	if syncedValue != "enc:v1:incremental" {
		t.Fatalf("incremental mirror value = %q, want latest remote value", syncedValue)
	}
	if err := source.store.serverWriteDB.Close(); err != nil {
		t.Fatalf("close remote handle for mirror-read check: %v", err)
	}
	if err := source.store.serverReadDB.Close(); err != nil {
		t.Fatalf("close remote read handle for mirror-read check: %v", err)
	}
	var value string
	if err := source.store.ServerDB.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, "mirror-test").Scan(&value); err != nil {
		t.Fatalf("read from fresh mirror after remote handle closed: %v", err)
	}
	if value != "enc:v1:incremental" {
		t.Fatalf("degraded mirror read = %q, want incrementally synced encrypted source value", value)
	}
	fresh, err := mirror.Fresh(ctx, "srv_app_secrets", time.Hour)
	if err != nil {
		t.Fatalf("check mirror freshness: %v", err)
	}
	if !fresh {
		t.Fatal("successfully synced mirror table is not marked fresh")
	}
	if _, err := mirror.raw.ExecContext(ctx, `UPDATE cache_meta SET synced_at = ? WHERE table_name = ?`, time.Now().UTC().Add(-2*time.Hour).Format(time.RFC3339Nano), "srv_app_secrets"); err != nil {
		t.Fatalf("mark mirror metadata stale: %v", err)
	}
	var usersMetadata int
	if err := mirror.raw.QueryRowContext(ctx, `SELECT 1 FROM cache_meta WHERE table_name = 'usr_admins'`).Scan(&usersMetadata); err != nil {
		t.Fatalf("read users mirror metadata: %v", err)
	}
	if _, err := mirror.raw.ExecContext(ctx, `DELETE FROM cache_meta WHERE table_name = 'srv_app_secrets'`); err != nil {
		t.Fatalf("remove server secrets sync metadata: %v", err)
	}
	if mirror.HasUsableSnapshot(ctx) {
		t.Fatal("mirror with missing app_secrets sync metadata reports a usable snapshot")
	}
}

func TestNormalizeRemoteMirrorValuesMatchesSQLiteStorageTypes(t *testing.T) {
	for _, test := range []struct {
		name  string
		value any
		kind  string
		want  any
	}{
		{name: "text", value: []byte("account@example.test"), kind: "TEXT", want: "account@example.test"},
		{name: "integer", value: []byte("42"), kind: "INTEGER", want: int64(42)},
		{name: "numeric", value: []byte("3.5"), kind: "NUMERIC", want: float64(3.5)},
		{name: "blob", value: []byte{0, 1, 2}, kind: "BLOB", want: []byte{0, 1, 2}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := normalizeRemoteMirrorValue(test.value, test.kind)
			if err != nil {
				t.Fatalf("normalizeRemoteMirrorValue: %v", err)
			}
			switch want := test.want.(type) {
			case []byte:
				gotBytes, ok := got.([]byte)
				if !ok || string(gotBytes) != string(want) {
					t.Fatalf("normalized value = %#v, want bytes %v", got, want)
				}
			default:
				if got != want {
					t.Fatalf("normalized value = %#v, want %#v", got, want)
				}
			}
		})
	}
}

func TestMirrorTimestampEqualHandlesSQLiteAndRemoteLayouts(t *testing.T) {
	if !mirrorTimestampEqual("2026-12-26T00:00:00Z", "2026-12-26 00:00:00+00:00") {
		t.Fatal("equivalent UTC timestamps with SQLite and RFC3339 layouts did not match")
	}
	if mirrorTimestampEqual("2026-12-26T00:00:00Z", "2026-12-26T00:00:01Z") {
		t.Fatal("different timestamps matched")
	}
}

func TestDegradedWriteIsAtomicWithMirrorJournal(t *testing.T) {
	dir := t.TempDir()
	serverObserver := &dbMetricsObserver{role: "server"}
	usersObserver := &dbMetricsObserver{role: "users"}
	remote, err := openSQLiteMirror(filepath.Join(dir, "remote", "primary.db"), true, serverObserver, usersObserver)
	if err != nil {
		t.Fatalf("open remote schema source: %v", err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.store.ServerDB.Exec(`INSERT INTO app_secrets (name,value,version,updated_at) VALUES (?,?,?,?)`, "mirror-test", "enc:v1:before", 1, "2026-12-26T00:00:00Z"); err != nil {
		t.Fatalf("insert source secret: %v", err)
	}
	mirror, err := openSQLiteMirror(filepath.Join(dir, "mirror", "cache.db"), true, serverObserver, usersObserver)
	if err != nil {
		t.Fatalf("open SQLite mirror: %v", err)
	}
	defer func() { _ = mirror.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := mirror.SyncFrom(ctx, remote.store); err != nil {
		t.Fatalf("sync SQLite mirror: %v", err)
	}
	remote.store.mirror = mirror
	remote.store.mirrorMaxAge = time.Hour
	remote.store.mirrorActive.Store(true)
	degradedEvents := make(chan error, 1)
	remote.store.SetDatabaseDegradedHandler(func(_ context.Context, err error) {
		degradedEvents <- err
	})
	if err := remote.store.serverWriteDB.Close(); err != nil {
		t.Fatalf("close remote writer to simulate a connection loss: %v", err)
	}
	if err := remote.store.Write(ctx, ServerRole, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value = ?, updated_at = ? WHERE name = ?`, "enc:v1:after", "2026-12-26T00:00:01Z", "mirror-test")
		return err
	}); err != nil {
		t.Fatalf("write while degraded: %v", err)
	}
	if !remote.store.Degraded() {
		t.Fatal("first remote write connection failure did not switch the store to degraded mode")
	}
	select {
	case callbackErr := <-degradedEvents:
		if callbackErr == nil {
			t.Fatal("database degraded transition callback omitted the remote connection failure")
		}
	case <-time.After(time.Second):
		t.Fatal("database degraded transition did not dispatch its immediate callback")
	}
	var value string
	if err := remote.store.ServerDB.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, "mirror-test").Scan(&value); err != nil {
		t.Fatalf("read degraded write from mirror: %v", err)
	}
	if value != "enc:v1:after" {
		t.Fatalf("degraded mirror value = %q, want local update", value)
	}
	var table, rowKey, operation, rowData, baseUpdatedAt, baseRow, writtenAt string
	if err := mirror.raw.QueryRowContext(ctx, `SELECT table_name,row_key,op,row_data,base_updated_at,base_row,written_at FROM mirror_journal`).Scan(&table, &rowKey, &operation, &rowData, &baseUpdatedAt, &baseRow, &writtenAt); err != nil {
		t.Fatalf("read atomic mirror journal entry: %v", err)
	}
	if table != "srv_app_secrets" || rowKey == "" || operation != "update" || !strings.Contains(rowData, "enc:v1:after") || baseUpdatedAt != "2026-12-26T00:00:00Z" || !strings.Contains(baseRow, "enc:v1:before") || writtenAt == "" {
		t.Fatalf("journal entry = table %q key %q op %q result %q base_updated_at %q base %q written_at %q", table, rowKey, operation, rowData, baseUpdatedAt, baseRow, writtenAt)
	}
	writeErr := remote.store.Write(ctx, ServerRole, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value = ? WHERE name = ?`, "enc:v1:rolled-back", "mirror-test"); err != nil {
			return err
		}
		return errors.New("reject transaction")
	})
	if writeErr == nil {
		t.Fatal("degraded write with callback error succeeded")
	}
	var journalCount int
	if err := mirror.raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&journalCount); err != nil {
		t.Fatalf("count journal entries: %v", err)
	}
	if journalCount != 1 {
		t.Fatalf("journal entries after rollback = %d, want 1", journalCount)
	}
	select {
	case callbackErr := <-degradedEvents:
		t.Fatalf("degraded store dispatched another transition callback: %v", callbackErr)
	default:
	}
}

func TestSyncMirrorPreservesReplayCountsAcrossFailedFullSync(t *testing.T) {
	dir := t.TempDir()
	serverObserver := &dbMetricsObserver{role: "server"}
	usersObserver := &dbMetricsObserver{role: "users"}
	remote, err := openSQLiteMirror(filepath.Join(dir, "remote", "primary.db"), true, serverObserver, usersObserver)
	if err != nil {
		t.Fatalf("open remote schema source: %v", err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.store.ServerDB.Exec(`INSERT INTO app_secrets (name,value,version,updated_at) VALUES (?,?,?,?)`, "mirror-test", "enc:v1:before", 1, "2026-12-26T00:00:00Z"); err != nil {
		t.Fatalf("insert source secret: %v", err)
	}
	mirror, err := openSQLiteMirror(filepath.Join(dir, "mirror", "cache.db"), true, serverObserver, usersObserver)
	if err != nil {
		t.Fatalf("open SQLite mirror: %v", err)
	}
	defer func() { _ = mirror.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := mirror.SyncFrom(ctx, remote.store); err != nil {
		t.Fatalf("sync initial mirror: %v", err)
	}
	remote.store.mirror = mirror
	remote.store.mirrorActive.Store(true)
	remote.store.enterDegraded(errors.New("remote connection unavailable"))
	if err := remote.store.Write(ctx, ServerRole, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value=?,updated_at=? WHERE name=?`, "enc:v1:after", "2026-12-26T00:00:01Z", "mirror-test")
		return err
	}); err != nil {
		t.Fatalf("write while degraded: %v", err)
	}
	closedReader, err := openSQLiteMirrorRole(remote.path, ServerRole, serverObserver)
	if err != nil {
		t.Fatalf("open temporary remote reader: %v", err)
	}
	if err := closedReader.Close(); err != nil {
		t.Fatalf("close temporary remote reader: %v", err)
	}
	remote.store.serverReadDB = closedReader
	if err := remote.store.SyncMirror(ctx); err == nil {
		t.Fatal("full sync succeeded with a closed remote read handle")
	}
	if !remote.store.Degraded() {
		t.Fatal("store left degraded mode before its full sync completed")
	}
	if _, replayed, _ := remote.store.MirrorRecoveryStats(); replayed != 1 {
		t.Fatalf("replayed writes after failed full sync = %d, want 1", replayed)
	}
	remote.store.serverReadDB = remote.store.serverWriteDB
	if err := remote.store.SyncMirror(ctx); err != nil {
		t.Fatalf("complete full sync after restoring remote read handle: %v", err)
	}
	if remote.store.Degraded() {
		t.Fatal("store remained degraded after the resumed full sync")
	}
	if _, replayed, _ := remote.store.MirrorRecoveryStats(); replayed != 1 {
		t.Fatalf("replayed writes in recovery stats = %d, want persisted count 1", replayed)
	}
}

func TestSyncMirrorReplaysJournalIdempotentlyAndKeepsRemoteConflicts(t *testing.T) {
	for _, test := range []struct {
		name          string
		remoteValue   string
		remoteUpdated string
		wantValue     string
	}{
		{name: "apply local write", wantValue: "enc:v1:local"},
		{name: "recognize replay after remote commit", remoteValue: "enc:v1:local", remoteUpdated: "2026-12-26T00:00:01Z", wantValue: "enc:v1:local"},
		{name: "keep remote conflict", remoteValue: "enc:v1:remote", remoteUpdated: "2026-12-26T00:00:02Z", wantValue: "enc:v1:remote"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			serverObserver := &dbMetricsObserver{role: "server"}
			usersObserver := &dbMetricsObserver{role: "users"}
			remote, err := openSQLiteMirror(filepath.Join(dir, "remote", "primary.db"), true, serverObserver, usersObserver)
			if err != nil {
				t.Fatalf("open remote schema source: %v", err)
			}
			defer func() { _ = remote.Close() }()
			if _, err := remote.store.ServerDB.Exec(`INSERT INTO app_secrets (name,value,version,updated_at) VALUES (?,?,?,?)`, "mirror-test", "enc:v1:base", 1, "2026-12-26T00:00:00Z"); err != nil {
				t.Fatalf("insert source secret: %v", err)
			}
			mirror, err := openSQLiteMirror(filepath.Join(dir, "mirror", "cache.db"), true, serverObserver, usersObserver)
			if err != nil {
				t.Fatalf("open SQLite mirror: %v", err)
			}
			defer func() { _ = mirror.Close() }()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := mirror.SyncFrom(ctx, remote.store); err != nil {
				t.Fatalf("sync SQLite mirror: %v", err)
			}
			remote.store.mirror = mirror
			remote.store.mirrorActive.Store(true)
			if test.name == "keep remote conflict" {
				auditLogger, err := logger.New(filepath.Join(dir, "logs"), true)
				if err != nil {
					t.Fatalf("open audit logger: %v", err)
				}
				defer auditLogger.Close()
				remote.store.SetAuditLogger(auditLogger)
			}
			remote.store.enterDegraded(errors.New("remote connection unavailable"))
			if err := remote.store.Write(ctx, ServerRole, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value = ?, updated_at = ? WHERE name = ?`, "enc:v1:local", "2026-12-26T00:00:01Z", "mirror-test")
				return err
			}); err != nil {
				t.Fatalf("write while degraded: %v", err)
			}
			if test.remoteUpdated != "" {
				tx, err := remote.store.serverWriteDB.BeginTx(ctx, nil)
				if err != nil {
					t.Fatalf("begin direct remote mutation: %v", err)
				}
				if _, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value=?,updated_at=? WHERE name=?`, test.remoteValue, test.remoteUpdated, "mirror-test"); err != nil {
					_ = tx.Rollback()
					t.Fatalf("change remote row before replay: %v", err)
				}
				if err := tx.Commit(); err != nil {
					t.Fatalf("commit remote row before replay: %v", err)
				}
			}
			if err := remote.store.SyncMirror(ctx); err != nil {
				t.Fatalf("replay and sync mirror: %v", err)
			}
			if remote.store.Degraded() {
				t.Fatal("store remained degraded after successful journal replay and full sync")
			}
			if count, err := mirror.journalCount(ctx); err != nil || count != 0 {
				t.Fatalf("journal count = %d, error %v; want empty journal", count, err)
			}
			for name, db := range map[string]DatabaseAccess{"remote": remote.store.ServerDB, "mirror": mirror.store.ServerDB} {
				var value string
				if err := db.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, "mirror-test").Scan(&value); err != nil {
					t.Fatalf("read %s row after recovery: %v", name, err)
				}
				if value != test.wantValue {
					t.Fatalf("%s value after recovery = %q, want %q", name, value, test.wantValue)
				}
			}
			if test.name == "keep remote conflict" {
				for _, action := range []string{"db.sync_conflict", "db.recovered"} {
					var count int
					if err := remote.store.serverWriteDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_audit_log WHERE action=?`, action).Scan(&count); err != nil {
						t.Fatalf("count %s audit database mirror rows: %v", action, err)
					}
					if count != 1 {
						t.Errorf("%s audit database mirror rows = %d, want 1", action, count)
					}
				}
			}
		})
	}
}

func TestSQLiteMirrorCrossNodeRecoveryKeepsFirstRemoteWrite(t *testing.T) {
	dir := t.TempDir()
	serverObserver := &dbMetricsObserver{role: "server"}
	usersObserver := &dbMetricsObserver{role: "users"}
	remote, err := openSQLiteMirror(filepath.Join(dir, "remote", "primary.db"), true, serverObserver, usersObserver)
	if err != nil {
		t.Fatalf("open shared remote database: %v", err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.store.ServerDB.Exec(`INSERT INTO app_secrets (name,value,version,updated_at) VALUES (?,?,?,?)`, "mirror-test", "enc:v1:base", 1, "2026-12-26T00:00:00Z"); err != nil {
		t.Fatalf("insert shared source secret: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	nodes := make([]*Store, 2)
	mirrors := make([]*sqliteMirror, 2)
	for index, name := range []string{"node-a", "node-b"} {
		mirror, err := openSQLiteMirror(filepath.Join(dir, name, "cache.db"), true, serverObserver, usersObserver)
		if err != nil {
			t.Fatalf("open %s local mirror: %v", name, err)
		}
		mirrors[index] = mirror
		defer func() { _ = mirror.Close() }()
		if err := mirror.SyncFrom(ctx, remote.store); err != nil {
			t.Fatalf("seed %s local mirror: %v", name, err)
		}
		node := NewTestStoreWithDatabases(remote.store.serverWriteDB, remote.store.usersWriteDB)
		node.serverReadDB = remote.store.serverReadDB
		node.usersReadDB = remote.store.usersReadDB
		node.driver = "postgres"
		node.clusterDatabase = true
		node.metrics = []*dbMetricsObserver{serverObserver, usersObserver}
		node.mirror = mirror
		node.mirrorActive.Store(true)
		nodes[index] = node
	}
	auditLogger, err := logger.New(filepath.Join(dir, "node-b-logs"), true)
	if err != nil {
		t.Fatalf("open node-b audit logger: %v", err)
	}
	defer auditLogger.Close()
	nodes[1].SetAuditLogger(auditLogger)

	for index, write := range []struct {
		nodeName  string
		value     string
		updatedAt string
	}{
		{nodeName: "node-a", value: "enc:v1:node-a", updatedAt: "2026-12-26T00:00:01Z"},
		{nodeName: "node-b", value: "enc:v1:node-b", updatedAt: "2026-12-26T00:00:02Z"},
	} {
		nodes[index].enterDegraded(errors.New("remote connection unavailable"))
		if err := nodes[index].Write(ctx, ServerRole, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value = ?, updated_at = ? WHERE name = ?`, write.value, write.updatedAt, "mirror-test")
			return err
		}); err != nil {
			t.Fatalf("write from %s while degraded: %v", write.nodeName, err)
		}
	}
	for index, want := range []int{1, 2} {
		if count, err := mirrors[index].journalCount(ctx); err != nil || count != want {
			t.Fatalf("node-%c journal count = %d, error %v; want %d", 'a'+rune(index), count, err, want)
		}
	}

	if err := nodes[0].SyncMirror(ctx); err != nil {
		t.Fatalf("recover node-a journal: %v", err)
	}
	if err := nodes[1].SyncMirror(ctx); err != nil {
		t.Fatalf("recover node-b journal: %v", err)
	}
	for index, nodeName := range []string{"node-a", "node-b"} {
		if nodes[index].Degraded() {
			t.Errorf("%s remained degraded after full sync", nodeName)
		}
		if count, err := mirrors[index].journalCount(ctx); err != nil || count != 0 {
			t.Errorf("%s journal count = %d, error %v; want empty", nodeName, count, err)
		}
		var value string
		if err := mirrors[index].store.ServerDB.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, "mirror-test").Scan(&value); err != nil {
			t.Fatalf("read %s recovered secret: %v", nodeName, err)
		}
		if value != "enc:v1:node-a" {
			t.Errorf("%s recovered value = %q, want first remote write", nodeName, value)
		}
	}
	if conflicts := nodes[1].mirrorConflictCount.Load(); conflicts != 1 {
		t.Errorf("node-b conflict count = %d, want 1", conflicts)
	}
	var conflicts int
	if err := remote.store.serverWriteDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_audit_log WHERE action = ?`, "db.sync_conflict").Scan(&conflicts); err != nil {
		t.Fatalf("count cross-node conflict audit events: %v", err)
	}
	if conflicts != 1 {
		t.Errorf("cross-node conflict audit events = %d, want 1", conflicts)
	}
}
