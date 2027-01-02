package store

import (
	"bytes"
	"context"
	"database/sql"
	"testing"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	_ "modernc.org/sqlite"
)

func TestClusterExportContextUsesTransactionDeadline(t *testing.T) {
	ctx, cancel := clusterExportContext(context.Background())
	defer cancel()
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining < 29*time.Second || remaining > 30*time.Second {
		t.Fatalf("cluster export deadline present=%t remaining=%s, want within one second of 30s", ok, remaining)
	}
}

func TestLocalTableForPhysicalUsesSQLiteRoleRegistry(t *testing.T) {
	registry := map[string]DBRole{"config": ServerRole, "users": UsersRole}
	role, table, ok := localTableForPhysical("usr_users", registry)
	if !ok || role != UsersRole || table != "users" {
		t.Fatalf("usr_users mapping = (%q, %q, %v), want users role/table", role, table, ok)
	}
	if _, _, ok := localTableForPhysical("usr_missing", registry); ok {
		t.Fatal("unregistered shared table unexpectedly mapped to a local table")
	}
}

func TestCopyClusterTableReencryptsSensitiveValuesAndChecksCounts(t *testing.T) {
	ctx := context.Background()
	sourceDB := openClusterExportTestDB(t, "source")
	destinationDB := openClusterExportTestDB(t, "destination")
	if _, err := sourceDB.Exec(`CREATE TABLE srv_sensitive (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := destinationDB.Exec(`CREATE TABLE sensitive (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	oldKey := bytes.Repeat([]byte{1}, appcrypto.KeySize)
	newKey := bytes.Repeat([]byte{2}, appcrypto.KeySize)
	oldCiphertext, err := appcrypto.EncryptGCM(oldKey, []byte("private value"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sourceDB.Exec(`INSERT INTO srv_sensitive(id,payload) VALUES(1,?)`, "enc:v1:"+oldCiphertext); err != nil {
		t.Fatal(err)
	}
	sourceTx, err := sourceDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	destinationTx, err := destinationDB.BeginTx(ctx, nil)
	if err != nil {
		_ = sourceTx.Rollback()
		t.Fatal(err)
	}
	count, err := copyClusterTable(ctx, sourceTx, destinationTx, "sqlite", "srv_sensitive", "sensitive", oldKey, newKey)
	if err != nil || count != 1 {
		t.Fatalf("copyClusterTable() = (%d, %v), want (1, nil)", count, err)
	}
	var stored string
	if err := destinationTx.QueryRow(`SELECT payload FROM sensitive WHERE id=1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	plain, err := config.DecryptSecretValue(newKey, stored)
	if err != nil || plain != "private value" {
		t.Fatalf("destination secret = %q, err=%v", plain, err)
	}
	if _, err := config.DecryptSecretValue(oldKey, stored); err == nil {
		t.Fatal("destination value remained encrypted under the shared key")
	}
	if err := destinationTx.Commit(); err != nil {
		t.Fatal(err)
	}
	_ = sourceTx.Rollback()
}

func openClusterExportTestDB(t *testing.T, suffix string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+t.Name()+"_"+suffix+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close %s database: %v", suffix, err)
		}
	})
	return db
}
