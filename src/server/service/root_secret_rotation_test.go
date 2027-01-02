package service

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/store"
)

func TestRootSecretRotationProcessesRowsInBoundedBatches(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	if err := st.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE rotation_batch_probe (id INTEGER PRIMARY KEY, processed INTEGER NOT NULL DEFAULT 0)`); err != nil {
			return err
		}
		for id := 1; id <= 1201; id++ {
			if _, err := tx.ExecContext(ctx, `INSERT INTO rotation_batch_probe(id) VALUES(?)`, id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	type row struct{ id int64 }
	batchSizes := make([]int, 0, 3)
	readDeadlines := make([]time.Time, 0, 3)
	writeDeadlines := make([]time.Time, 0, 3)
	err := rotateRowsInBatches(ctx, func(ctx context.Context, cursor any) (*sql.Rows, error) {
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Fatal("batch read context has no deadline")
		}
		readDeadlines = append(readDeadlines, deadline)
		if cursor == nil {
			return st.UsersDB.QueryContext(ctx, `SELECT id FROM rotation_batch_probe ORDER BY id`)
		}
		return st.UsersDB.QueryContext(ctx, `SELECT id FROM rotation_batch_probe WHERE id>? ORDER BY id`, cursor)
	}, func(value row) any { return value.id }, func(rows *sql.Rows) (row, error) {
		var value row
		err := rows.Scan(&value.id)
		return value, err
	}, func(batch []row) error {
		batchSizes = append(batchSizes, len(batch))
		return writeRootSecretRotationBatch(ctx, st, store.UsersRole, func(writeCtx context.Context, tx *sql.Tx) error {
			deadline, ok := writeCtx.Deadline()
			if !ok {
				t.Fatal("batch write context has no deadline")
			}
			writeDeadlines = append(writeDeadlines, deadline)
			for _, value := range batch {
				if _, err := tx.ExecContext(writeCtx, `UPDATE rotation_batch_probe SET processed=1 WHERE id=?`, value.id); err != nil {
					return err
				}
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("rotate rows in batches: %v", err)
	}
	if len(batchSizes) != 3 || batchSizes[0] != 500 || batchSizes[1] != 500 || batchSizes[2] != 201 {
		t.Fatalf("batch sizes = %v, want [500 500 201]", batchSizes)
	}
	if len(readDeadlines) != 3 {
		t.Fatalf("batch read deadlines = %d, want 3", len(readDeadlines))
	}
	for index, deadline := range readDeadlines {
		remaining := time.Until(deadline)
		if remaining < 59*time.Second || remaining > 60*time.Second {
			t.Errorf("batch %d deadline has %s remaining, want 60s", index, remaining)
		}
	}
	if len(writeDeadlines) != 3 {
		t.Fatalf("batch write deadlines = %d, want 3", len(writeDeadlines))
	}
	for index, deadline := range writeDeadlines {
		remaining := time.Until(deadline)
		if remaining < 59*time.Second || remaining > 60*time.Second {
			t.Errorf("batch %d write deadline has %s remaining, want 60s", index, remaining)
		}
	}
	var processed int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM rotation_batch_probe WHERE processed=1`).Scan(&processed); err != nil {
		t.Fatal(err)
	}
	if processed != 1201 {
		t.Fatalf("processed rows = %d, want 1201", processed)
	}
}

func TestRootSecretRotationRejectsUnsupportedAndCredentialActors(t *testing.T) {
	st := newFullSchemaStore(t)
	svc, err := NewRootSecretRotationService(st, t.TempDir(), make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []RootSecretRotationRequest{
		{Name: "cookie_signing_key", Actor: "cli:root", Reason: "approved by operator"},
		{Name: "installation_secret", Actor: "server.operator_token", Reason: "approved by operator"},
		{Name: "encryption_key", Actor: "cli:root", Reason: "short"},
	} {
		if _, err := svc.Rotate(context.Background(), request); err == nil {
			t.Errorf("Rotate(%+v) unexpectedly accepted", request)
		}
	}
}

func TestRootSecretRotationCountsReasonCharacters(t *testing.T) {
	st := newFullSchemaStore(t)
	svc, err := NewRootSecretRotationService(st, t.TempDir(), make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Rotate(context.Background(), RootSecretRotationRequest{
		Name: "installation_secret", Actor: "cli:root", Reason: "計画された鍵交換を実施",
	}); err != nil {
		t.Fatalf("Rotate rejected a reason with 11 characters: %v", err)
	}
}

func TestEncryptionRotationIntentPrecedesStagingAndIsDiscardedWithoutAKey(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	key := bytes.Repeat([]byte{0x43}, 32)
	configDir := t.TempDir()
	secrets := "security:\n  encryption_key: " + base64.StdEncoding.EncodeToString(key) + "\n  encryption_key_version: 1\n"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secrets), 0600); err != nil {
		t.Fatal(err)
	}
	svc, err := NewRootSecretRotationService(st, configDir, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := json.Marshal(map[string]string{"actor": "admin:primary", "reason": "scheduled encryption key change", "source_ip": "192.0.2.7", "started_at": time.Now().UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.writeEncryptionRotationIntent(ctx, string(intent)); err != nil {
		t.Fatal(err)
	}
	var persisted string
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='encryption_key_rotation_audit'`).Scan(&persisted); err != nil || persisted != string(intent) {
		t.Fatalf("rotation intent persisted=%q error=%v", persisted, err)
	}
	if _, err := os.Stat(filepath.Join(configDir, "secrets.yml.new")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged key exists before staging: error=%v", err)
	}
	if err := svc.RecoverPending(ctx); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name='encryption_key_rotation_audit'`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("orphan rotation intent count=%d, want removed without audit event", remaining)
	}
}

func TestRecoverPendingEncryptionRotationDiscardsPreviousKeyWithoutStagedOrPersistedNextKey(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	oldKey := bytes.Repeat([]byte{0x26}, 32)
	nextKey := bytes.Repeat([]byte{0x62}, 32)
	configDir := t.TempDir()
	secrets := "security:\n  encryption_key: " + base64.StdEncoding.EncodeToString(oldKey) + "\n  encryption_key_version: 1\n"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secrets), 0600); err != nil {
		t.Fatal(err)
	}
	wrapped, err := appcrypto.EncryptGCM(nextKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := json.Marshal(map[string]string{"actor": "admin:primary", "reason": "planned encryption key update", "source_ip": "192.0.2.7", "started_at": time.Now().UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range [][2]string{
		{"encryption_key_previous", "enc:v1:" + wrapped},
		{"encryption_key_previous_until", time.Now().UTC().Add(encryptionKeyGrace).Format(time.RFC3339)},
		{"encryption_key_rotation_audit", string(intent)},
	} {
		if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, row[0], row[1], time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	svc, err := NewRootSecretRotationService(st, configDir, oldKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RecoverPending(ctx); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name IN ('encryption_key_previous','encryption_key_previous_until','encryption_key_rotation_audit')`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("unactivated rotation rows remaining=%d, want discarded", remaining)
	}
	activeKey, err := readStagedKey(filepath.Join(configDir, "secrets.yml"))
	if err != nil || !bytes.Equal(activeKey, oldKey) {
		t.Fatalf("active key changed during abandoned rotation=%t error=%v", !bytes.Equal(activeKey, oldKey), err)
	}
}

func TestEncryptionKeyRotationReencryptsPersistedDataAndRefreshesRuntime(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	oldKey := bytes.Repeat([]byte{0x19}, 32)
	secretValue, err := config.EncryptSecretValue(oldKey, "webhook-secret")
	if err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	secrets := "security:\n  encryption_key: " + base64.StdEncoding.EncodeToString(oldKey) + "\n  encryption_key_version: 1\ncontact:\n  general:\n    webhooks:\n      generic_secret: " + secretValue + "\n"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secrets), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewBillingService(st, oldKey); err != nil {
		t.Fatal(err)
	}
	totpPlaintext := "JBSWY3DPEHPK3PXP"
	encryptedAdminTOTP, err := appcrypto.EncryptGCM(oldKey, []byte(totpPlaintext))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state,created_at) VALUES('admin',7,?,'active',1)`, "enc:v1:"+encryptedAdminTOTP); err != nil {
		t.Fatal(err)
	}
	encryptedTOTP, err := appcrypto.EncryptGCM(oldKey, []byte("JBSWY3DPEHPK3PXP-USER"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state,created_at) VALUES('user',7,?,'active',1)`, "enc:v1:"+encryptedTOTP); err != nil {
		t.Fatal(err)
	}
	billingCiphertext, err := appcrypto.EncryptGCM(oldKey, []byte("provider-reference"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_providers(id,category,credentials_ciphertext,created_at,updated_at) VALUES('test','payment',?,1,1)`, billingCiphertext); err != nil {
		t.Fatal(err)
	}
	cleanupReference, err := encryptPrivacyCleanupReference(oldKey, privacyCleanupReference{ProviderID: "stripe", Reference: "cus_privacy"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO privacy_cleanup_outbox(id,request_id,subject_ref,target_kind,target,action,reference_enc,attempts,next_attempt_at,last_error_code,created_at,updated_at) VALUES('provider-cleanup','request','subject','provider','provider.billing_customer','provider',?,0,1,NULL,1,1)`, cleanupReference); err != nil {
		t.Fatal(err)
	}
	svc, err := NewRootSecretRotationService(st, configDir, oldKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	hookCalled := false
	svc.SetEncryptionKeyChangeHook(func(_ context.Context, previous, next []byte, version int) error {
		hookCalled = bytes.Equal(previous, oldKey) && len(next) == 32 && version == 2
		return nil
	})
	result, err := svc.Rotate(ctx, RootSecretRotationRequest{Name: "encryption_key", Actor: "admin:primary", Reason: "planned encryption key update", SourceIP: "192.0.2.8"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Version != 2 || !hookCalled {
		t.Fatalf("rotation version=%d hookCalled=%t, want version 2 and runtime hook", result.Version, hookCalled)
	}
	newKey, err := readStagedKey(filepath.Join(configDir, "secrets.yml"))
	if err != nil || bytes.Equal(newKey, oldKey) {
		t.Fatalf("active key did not change: error=%v", err)
	}
	var rekeyedSecret string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT secret FROM totp_secrets WHERE user_type='admin' AND user_id=7`).Scan(&rekeyedSecret); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rekeyedSecret, "enc:v1:") {
		t.Fatalf("TOTP secret omitted the enc:v1 envelope: %q", rekeyedSecret)
	}
	decryptedTOTP, err := appcrypto.DecryptGCM(newKey, strings.TrimPrefix(rekeyedSecret, "enc:v1:"))
	if err != nil || string(decryptedTOTP) != totpPlaintext {
		t.Fatalf("TOTP was not re-encrypted with the active key: plaintext=%q error=%v", decryptedTOTP, err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT secret FROM totp_secrets WHERE user_type='user' AND user_id=7`).Scan(&rekeyedSecret); err != nil {
		t.Fatal(err)
	}
	decryptedTOTP, err = appcrypto.DecryptGCM(newKey, strings.TrimPrefix(rekeyedSecret, "enc:v1:"))
	if err != nil || !strings.HasPrefix(rekeyedSecret, "enc:v1:") || string(decryptedTOTP) != "JBSWY3DPEHPK3PXP-USER" {
		t.Fatalf("encrypted TOTP was not re-encrypted with the active key: plaintext=%q error=%v", decryptedTOTP, err)
	}
	var updatedBilling string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT credentials_ciphertext FROM billing_providers WHERE id='test'`).Scan(&updatedBilling); err != nil {
		t.Fatal(err)
	}
	decryptedBilling, err := appcrypto.DecryptGCM(newKey, updatedBilling)
	if err != nil || string(decryptedBilling) != "provider-reference" {
		t.Fatalf("billing ciphertext was not re-encrypted: plaintext=%q error=%v", decryptedBilling, err)
	}
	var rotatedCleanupReference string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT reference_enc FROM privacy_cleanup_outbox WHERE id='provider-cleanup'`).Scan(&rotatedCleanupReference); err != nil {
		t.Fatal(err)
	}
	decryptedCleanupReference, err := decryptPrivacyCleanupReference(newKey, rotatedCleanupReference)
	if err != nil || decryptedCleanupReference.Reference != "cus_privacy" || decryptedCleanupReference.ProviderID != "stripe" {
		t.Fatalf("pending provider cleanup reference was not re-encrypted: reference=%+v error=%v", decryptedCleanupReference, err)
	}
	versionValue, found, err := config.GetSecretValue(configDir, "security.encryption_key_version")
	if err != nil || !found || versionValue != "2" {
		t.Fatalf("active key version=%q found=%t error=%v, want 2", versionValue, found, err)
	}
	rotatedAt, found, err := config.GetSecretValue(configDir, "security.encryption_key_rotated_at")
	if err != nil || !found {
		t.Fatalf("active key rotation timestamp=%q found=%t error=%v", rotatedAt, found, err)
	}
	if _, err := time.Parse(time.RFC3339, rotatedAt); err != nil {
		t.Fatalf("active key rotation timestamp %q is not RFC3339: %v", rotatedAt, err)
	}
	loadedConfig, err := config.LoadServerConfigFromDir(configDir)
	if err != nil || loadedConfig.Server.Security.EncryptionKeyRotatedAt != rotatedAt {
		t.Fatalf("loaded config rotation timestamp=%q error=%v, want %q", loadedConfig.Server.Security.EncryptionKeyRotatedAt, err, rotatedAt)
	}
	loadedSecret, secretFound, err := config.GetSecretValue(configDir, "contact.general.webhooks.generic_secret")
	if err != nil || !secretFound {
		t.Fatal(err)
	}
	decryptedSecret, err := config.DecryptSecretValue(newKey, loadedSecret)
	if err != nil || decryptedSecret != "webhook-secret" {
		t.Fatalf("file-backed secret was not re-encrypted: plaintext=%q error=%v", decryptedSecret, err)
	}
}

func TestRecoverPendingEncryptionRotationAfterDatabaseCommitBeforeRename(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	oldKey := bytes.Repeat([]byte{0x31}, 32)
	newKey := bytes.Repeat([]byte{0x72}, 32)
	configDir := t.TempDir()
	oldSecret, err := config.EncryptSecretValue(oldKey, "webhook-secret")
	if err != nil {
		t.Fatal(err)
	}
	newSecret, err := config.EncryptSecretValue(newKey, "webhook-secret")
	if err != nil {
		t.Fatal(err)
	}
	active := "security:\n  encryption_key: " + base64.StdEncoding.EncodeToString(oldKey) + "\n  encryption_key_version: 1\ncontact:\n  general:\n    webhooks:\n      generic_secret: " + oldSecret + "\n"
	rotatedAt := time.Now().UTC().Format(time.RFC3339)
	staged := "security:\n  encryption_key: " + base64.StdEncoding.EncodeToString(newKey) + "\n  encryption_key_version: 2\n  encryption_key_rotated_at: " + rotatedAt + "\ncontact:\n  general:\n    webhooks:\n      generic_secret: " + newSecret + "\n"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(active), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml.new"), []byte(staged), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	metadata := map[string]string{
		"actor": "admin:primary", "reason": "planned encryption key update",
		"source_ip": "192.0.2.10", "started_at": now.Format(time.RFC3339Nano),
	}
	intent, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	wrappedOld, err := appcrypto.EncryptGCM(newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, "encryption_key_rotation_audit", string(intent), now.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, "encryption_key_previous", "enc:v1:"+wrappedOld, now.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, "encryption_key_previous_until", now.Add(encryptionKeyGrace).Format(time.RFC3339), now.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if _, err := NewBillingService(st, oldKey); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_providers(id,category,credentials_ciphertext,created_at,updated_at) VALUES('recovery','payment',?,1,1)`, mustEncryptGCM(t, oldKey, []byte("billing-secret"))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml.new.rotation"), intent, 0600); err != nil {
		t.Fatal(err)
	}
	svc, err := NewRootSecretRotationService(st, configDir, oldKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RecoverPending(ctx); err != nil {
		t.Fatalf("recover committed rotation before staged-key activation: %v", err)
	}
	activeKey, err := readStagedKey(filepath.Join(configDir, "secrets.yml"))
	if err != nil || !bytes.Equal(activeKey, newKey) {
		t.Fatalf("active encryption key recovered=%t error=%v", bytes.Equal(activeKey, newKey), err)
	}
	recoveredRotatedAt, found, err := config.GetSecretValue(configDir, "security.encryption_key_rotated_at")
	if err != nil || !found || recoveredRotatedAt != rotatedAt {
		t.Fatalf("recovered key rotation timestamp=%q found=%t error=%v, want %q", recoveredRotatedAt, found, err, rotatedAt)
	}
	var currentSecret string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT credentials_ciphertext FROM billing_providers WHERE id='recovery'`).Scan(&currentSecret); err != nil {
		t.Fatal(err)
	}
	plaintext, err := appcrypto.DecryptGCM(newKey, currentSecret)
	if err != nil || string(plaintext) != "billing-secret" {
		t.Fatalf("billing ciphertext after recovery = %q, %v", plaintext, err)
	}
	loadedSecret, found, err := config.GetSecretValue(configDir, "security.encryption_key")
	if err != nil || !found || loadedSecret != base64.StdEncoding.EncodeToString(newKey) {
		t.Fatalf("active key file after recovery = %q, found=%t, error=%v", loadedSecret, found, err)
	}
	loadedSecret, found, err = config.GetSecretValue(configDir, "contact.general.webhooks.generic_secret")
	if err != nil || !found {
		t.Fatalf("recovered file-backed secret missing: found=%t error=%v", found, err)
	}
	filePlaintext, err := config.DecryptSecretValue(newKey, loadedSecret)
	if err != nil || filePlaintext != "webhook-secret" {
		t.Fatalf("file-backed secret after recovery = %q, %v", filePlaintext, err)
	}
	var auditDetails string
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT details FROM audit_log WHERE action='security.encryption_key_rotated'`).Scan(&auditDetails); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(auditDetails, "recovered=true") {
		t.Fatalf("recovery audit details = %q, want recovered=true", auditDetails)
	}
	var remainingIntents int
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name='encryption_key_rotation_audit'`).Scan(&remainingIntents); err != nil || remainingIntents != 0 {
		t.Fatalf("rotation audit intent count = %d, error=%v", remainingIntents, err)
	}
}

func mustEncryptGCM(t *testing.T, key, plaintext []byte) string {
	t.Helper()
	ciphertext, err := appcrypto.EncryptGCM(key, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return ciphertext
}

func TestInstallationSecretRotationRetainsPreviousValueAndAudits(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	previous, err := st.EnsureInstallationSecret()
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewRootSecretRotationService(st, t.TempDir(), bytes.Repeat([]byte{0x21}, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.Rotate(ctx, RootSecretRotationRequest{Name: "installation_secret", Actor: "admin:primary", Reason: "planned installation secret update", SourceIP: "192.0.2.9"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Version != 2 || result.PreviousTo.IsZero() {
		t.Fatalf("rotation result = %+v, want version 2 and a grace expiry", result)
	}
	current, err := st.EnsureInstallationSecret()
	if err != nil {
		t.Fatal(err)
	}
	var storedPrevious string
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='installation_secret_previous'`).Scan(&storedPrevious); err != nil {
		t.Fatal(err)
	}
	decodedPrevious, err := base64.StdEncoding.DecodeString(storedPrevious)
	if err != nil || !bytes.Equal(decodedPrevious, previous) || bytes.Equal(current, previous) {
		t.Fatalf("installation secret values: previous retained=%t current changed=%t error=%v", bytes.Equal(decodedPrevious, previous), !bytes.Equal(current, previous), err)
	}
	var auditCount int
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action='security.installation_secret_rotated' AND actor_ip=''`).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("installation-secret rotation audit count = %d, want 1", auditCount)
	}
	if err := svc.RecoverPending(ctx); err != nil {
		t.Fatalf("first no-op pending recovery: %v", err)
	}
	if err := svc.RecoverPending(ctx); err != nil {
		t.Fatalf("repeated no-op pending recovery: %v", err)
	}
}
