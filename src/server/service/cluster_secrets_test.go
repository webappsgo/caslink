package service

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/store"
)

func TestEncryptionKeyRotationPayloadCarriesVersionAndTimestamp(t *testing.T) {
	encodedKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.DecodeKey(encodedKey)
	if err != nil {
		t.Fatal(err)
	}
	rotatedAt := time.Date(2026, time.December, 23, 12, 30, 0, 0, time.UTC).Format(time.RFC3339)
	payload, err := marshalEncryptionKeyRotationPayload(key, 7, rotatedAt)
	if err != nil {
		t.Fatal(err)
	}
	secrets, names, decoded, err := decodeEncryptionKeyRotation(string(payload), 7)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, key) || secrets["security.encryption_key_version"] != int64(7) || secrets["security.encryption_key_rotated_at"] != rotatedAt {
		t.Fatalf("decoded rotation secrets=%v key_matches=%t", secrets, bytes.Equal(decoded, key))
	}
	if len(names) != 3 || names[2] != "security.encryption_key_rotated_at" {
		t.Fatalf("rotation snapshot fields=%v, want key, version, and timestamp", names)
	}
	if _, _, _, err := decodeEncryptionKeyRotation(string(payload), 8); err == nil {
		t.Fatal("rotation payload with a mismatched row version was accepted")
	}
}

func TestAuditClusterSecretInsertConflict(t *testing.T) {
	svc := newClusterTestStore(t)
	if _, err := svc.store.ServerDB.Exec(`CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp INTEGER NOT NULL DEFAULT 0,level TEXT NOT NULL DEFAULT 'info',category TEXT NOT NULL,action TEXT NOT NULL,actor_type TEXT,actor_id TEXT,actor_ip TEXT,target_type TEXT,target_id TEXT,details TEXT,success INTEGER NOT NULL DEFAULT 1)`); err != nil {
		t.Fatal(err)
	}
	conflict := store.ErrClusterSecretRevisionConflict
	if err := svc.auditClusterSecretConflict(context.Background(), "sample.credential", conflict); err != conflict {
		t.Fatalf("auditClusterSecretConflict error=%v, want original revision conflict", err)
	}
	var count int
	if err := svc.store.ServerDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='config.secret_changed' AND target_id=? AND details LIKE '%conflict=true%'`, "sample.credential").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("conflict audit rows=%d, want 1", count)
	}
}

func TestSyncSecretsSeedsEncryptedValuesAndAppliesSharedSnapshot(t *testing.T) {
	svc := newClusterTestStore(t)
	for _, statement := range []string{
		`CREATE TABLE srv_secrets (key TEXT PRIMARY KEY,value_enc TEXT NOT NULL,version BIGINT NOT NULL DEFAULT 1,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,updated_by TEXT NOT NULL)`,
		`CREATE TABLE config_meta (id INTEGER PRIMARY KEY,version BIGINT NOT NULL,updated_at INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO config_meta(id,version) VALUES(1,0)`,
		`CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp INTEGER NOT NULL DEFAULT 0,level TEXT NOT NULL DEFAULT 'info',category TEXT NOT NULL,action TEXT NOT NULL,actor_type TEXT,actor_id TEXT,actor_ip TEXT,target_type TEXT,target_id TEXT,details TEXT,success INTEGER NOT NULL DEFAULT 1)`,
	} {
		if _, err := svc.store.ServerDB.Exec(statement); err != nil {
			t.Fatalf("prepare cluster secrets schema: %v", err)
		}
	}
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	svc.SetConfigDir(dir)
	path := filepath.Join(dir, "secrets.yml")
	contents := "# keep this comment\nsecurity:\n  encryption_key: " + key + "\nsample:\n  credential: first-secret\n  enabled: true\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	if err := svc.SyncSecrets(context.Background()); err != nil {
		t.Fatalf("seed secrets: %v", err)
	}
	rows, err := svc.store.ListClusterSecrets(context.Background())
	if err != nil || len(rows) != 2 {
		t.Fatalf("stored rows = %#v, err=%v; want two non-key secrets", rows, err)
	}
	for _, row := range rows {
		if !strings.HasPrefix(row.ValueEnc, "enc:v1:") || strings.Contains(row.ValueEnc, "first-secret") {
			t.Errorf("cluster row %q is not encrypted: %q", row.Key, row.ValueEnc)
		}
	}

	decodedKey, err := crypto.DecodeKey(key)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := config.EncryptSecretValue(decodedKey, "shared-secret\n")
	if err != nil {
		t.Fatal(err)
	}
	value, err := svc.store.SetClusterSecret(context.Background(), "sample.credential", encoded, ClusterNodeID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if value < 1 {
		t.Fatal("expected database write to produce a version")
	}
	if err := svc.SyncSecrets(context.Background()); err != nil {
		t.Fatalf("apply shared snapshot: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# keep this comment", "credential: shared-secret", "encryption_key: " + key} {
		if !strings.Contains(string(data), want) {
			t.Errorf("synchronized secrets file missing %q:\n%s", want, data)
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets file mode = %v, %v; want 0600", info, err)
	}
	if err := config.SetSecretConfigValues(dir, map[string]any{"sample.credential": "hand-edited"}); err != nil {
		t.Fatalf("edit local secret: %v", err)
	}
	if err := svc.SyncSecrets(context.Background()); err != nil {
		t.Fatalf("upload local secret edit: %v", err)
	}
	rows, err = svc.store.ListClusterSecrets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	foundEdited := false
	for _, row := range rows {
		if row.Key == "sample.credential" {
			decoded, err := config.DecryptSecretValue(decodedKey, row.ValueEnc)
			if err != nil || strings.TrimSpace(decoded) != "hand-edited" {
				t.Fatalf("shared local edit = %q, err=%v", decoded, err)
			}
			foundEdited = true
		}
	}
	if !foundEdited {
		t.Fatal("local secret edit was not uploaded")
	}
	if err := config.DeleteSecretConfigValue(dir, "sample.credential"); err != nil {
		t.Fatalf("remove local secret: %v", err)
	}
	if err := svc.SyncSecrets(context.Background()); err != nil {
		t.Fatalf("upload local secret removal: %v", err)
	}
	rows, err = svc.store.ListClusterSecrets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Key == "sample.credential" {
			t.Fatal("removed local secret remains in the shared database")
		}
	}
	if err := config.SetSecretConfigValues(dir, map[string]any{"sample.credential": "local-loser"}); err != nil {
		t.Fatalf("create conflicting local edit: %v", err)
	}
	encoded, err = config.EncryptSecretValue(decodedKey, "database-winner\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.store.SetClusterSecret(context.Background(), "sample.credential", encoded, "node-b", nil); err != nil {
		t.Fatalf("write competing cluster secret: %v", err)
	}
	if err := svc.SyncSecrets(context.Background()); err != nil {
		t.Fatalf("resolve concurrent secret edits: %v", err)
	}
	data, err = os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "credential: database-winner") || strings.Contains(string(data), "local-loser") {
		t.Fatalf("database-winning secret snapshot = %q, err=%v", data, err)
	}
	var conflicts int
	if err := svc.store.ServerDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='config.secret_changed' AND details LIKE '%conflict=true%' AND details LIKE '%config_file%'`).Scan(&conflicts); err != nil {
		t.Fatal(err)
	}
	if conflicts == 0 {
		t.Fatal("losing local secret edit was not audited")
	}
}
