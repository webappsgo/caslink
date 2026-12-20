package service

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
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
	err := rotateRowsInBatches(ctx, func(ctx context.Context, cursor any) (*sql.Rows, error) {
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
		return st.WriteUsers(ctx, func(tx *sql.Tx) error {
			for _, value := range batch {
				if _, err := tx.ExecContext(ctx, `UPDATE rotation_batch_probe SET processed=1 WHERE id=?`, value.id); err != nil {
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
		{Name: "installation_secret", Actor: "server.token", Reason: "approved by operator"},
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

func TestEncryptionKeyRotationReencryptsPersistedDataAndRefreshesRuntime(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	oldKey := bytes.Repeat([]byte{0x19}, 32)
	secretValue, err := config.EncryptSecretValue(oldKey, "webhook-secret")
	if err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	secrets := "security:\n  encryption_key: " + base64.StdEncoding.EncodeToString(oldKey) + "\n  encryption_key_version: 1\ncontact:\n  general:\n    webhooks:\n      test:\n        secret: " + secretValue + "\n"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secrets), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewBillingService(st, oldKey); err != nil {
		t.Fatal(err)
	}
	totpPlaintext := "JBSWY3DPEHPK3PXP"
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state,created_at) VALUES('admin',7,?,'active',1)`, totpPlaintext); err != nil {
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
		t.Fatalf("legacy TOTP was not encrypted with the active key: plaintext=%q error=%v", decryptedTOTP, err)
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
	loadedSecret, secretFound, err := config.GetSecretValue(configDir, "contact.general.webhooks.test.secret")
	if err != nil || !secretFound {
		t.Fatal(err)
	}
	decryptedSecret, err := config.DecryptSecretValue(newKey, loadedSecret)
	if err != nil || decryptedSecret != "webhook-secret" {
		t.Fatalf("file-backed secret was not re-encrypted: plaintext=%q error=%v", decryptedSecret, err)
	}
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
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action='security.installation_secret_rotated' AND actor_ip='192.0.2.9'`).Scan(&auditCount); err != nil {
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
