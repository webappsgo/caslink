package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestConfigWritesAdvanceRevisionAndDatabaseVersionAtomically(t *testing.T) {
	st := newSchemaTestStore(t)
	if err := st.SetConfigValue("web.title", `"First"`, "admin"); err != nil {
		t.Fatalf("insert config value: %v", err)
	}
	var revision, version int64
	if err := st.ServerDB.QueryRow(`SELECT revision FROM config WHERE key=?`, "web.title").Scan(&revision); err != nil {
		t.Fatal(err)
	}
	if err := st.ServerDB.QueryRow(`SELECT version FROM config_meta WHERE id=1`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if revision != 1 || version != 1 {
		t.Fatalf("initial config revision/version = %d/%d, want 1/1", revision, version)
	}
	if err := st.CompareAndSwapConfigValue(context.Background(), "web.title", `"Second"`, "node:node-a", &revision); err != nil {
		t.Fatalf("compare-and-swap config value: %v", err)
	}
	if err := st.CompareAndSwapConfigValue(context.Background(), "web.title", `"Stale"`, "node:node-b", &revision); !errors.Is(err, ErrConfigRevisionConflict) {
		t.Fatalf("stale config write error = %v, want revision conflict", err)
	}
	if err := st.ServerDB.QueryRow(`SELECT revision FROM config WHERE key=?`, "web.title").Scan(&revision); err != nil {
		t.Fatal(err)
	}
	if err := st.ServerDB.QueryRow(`SELECT version FROM config_meta WHERE id=1`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if revision != 2 || version != 2 {
		t.Fatalf("config revision/version after stale write = %d/%d, want 2/2", revision, version)
	}
}

func TestParseSecretUpdatedAtAcceptsPostgreSQLTimestampOffset(t *testing.T) {
	got, err := parseSecretUpdatedAt("2026-12-21 02:39:55.480039+00")
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, time.December, 21, 2, 39, 55, 480039000, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("parseSecretUpdatedAt() = %s, want %s", got, want)
	}
}

func TestInstallationSecretGraceExpiresAtRecordedTimestamp(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx := context.Background()
	secret := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x45}, 32))
	until := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	for _, row := range []struct{ name, value string }{
		{"installation_secret_previous", secret},
		{"installation_secret_previous_until", until.Format(time.RFC3339)},
	} {
		if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO app_secrets(name,value) VALUES(?,?)`, row.name, row.value); err != nil {
			t.Fatal(err)
		}
	}

	previous, expiresAt, err := st.InstallationSecretGrace(ctx, until.Add(-time.Second))
	if err != nil || string(previous) != string(bytes.Repeat([]byte{0x45}, 32)) || !expiresAt.Equal(until) {
		t.Fatalf("active installation secret grace = (%d bytes, %s, %v), want previous secret until %s", len(previous), expiresAt, err, until)
	}
	previous, expiresAt, err = st.InstallationSecretGrace(ctx, until)
	if err != nil || len(previous) != 0 || !expiresAt.Equal(until) {
		t.Fatalf("expired installation secret grace = (%d bytes, %s, %v), want no previous key and expiry %s", len(previous), expiresAt, err, until)
	}
}

func TestClusterSecretRevisionsRemainEncryptedAndAdvanceSharedVersion(t *testing.T) {
	base := newSchemaTestStore(t)
	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	defer func() { _ = cache.Close() }()
	st := NewTestClusterStoreFromStore(base, "postgres", "redis", cache)
	ctx := context.Background()
	if _, err := st.SetClusterSecret(ctx, "security.encryption_key", "enc:v1:never", "node-a", nil); !errors.Is(err, ErrClusterEncryptionKeyNotShared) {
		t.Fatalf("SetClusterSecret accepted the encryption-key row: %v", err)
	}
	if err := st.DeleteClusterSecret(ctx, "security.encryption_key", nil); !errors.Is(err, ErrClusterEncryptionKeyNotShared) {
		t.Fatalf("DeleteClusterSecret accepted the encryption-key row: %v", err)
	}
	if _, err := st.SetClusterSecret(ctx, "server.auth.saml.providers.default.sp_private_key_pem", "private-value", "node-a", nil); err == nil {
		t.Fatal("SetClusterSecret accepted a plaintext value")
	}
	version, err := st.SetClusterSecret(ctx, "server.auth.saml.providers.default.sp_private_key_pem", "enc:v1:first", "node-a", nil)
	if err != nil || version != 1 {
		t.Fatalf("create cluster secret version=%d err=%v; want version 1", version, err)
	}
	next, err := st.SetClusterSecret(ctx, "server.auth.saml.providers.default.sp_private_key_pem", "enc:v1:second", "node-b", nil)
	if err != nil || next != 2 {
		t.Fatalf("unconditional cluster secret update version=%d err=%v; want version 2", next, err)
	}
	if _, err := st.SetClusterSecret(ctx, "server.auth.saml.providers.default.sp_private_key_pem", "enc:v1:stale", "node-c", &version); !errors.Is(err, ErrClusterSecretRevisionConflict) {
		t.Fatalf("stale cluster secret update error=%v; want revision conflict", err)
	}
	next, err = st.SetClusterSecret(ctx, "server.auth.saml.providers.default.sp_private_key_pem", "enc:v1:third", "node-c", &next)
	if err != nil || next != 3 {
		t.Fatalf("compare-and-swap cluster secret update version=%d err=%v; want version 3", next, err)
	}
	secrets, err := st.ListClusterSecrets(ctx)
	if err != nil || len(secrets) != 1 || secrets[0].ValueEnc != "enc:v1:third" || secrets[0].Version != 3 || secrets[0].UpdatedBy != "node-c" {
		t.Fatalf("cluster secret snapshot=%+v err=%v", secrets, err)
	}
	sharedVersion, err := st.GetClusterSecretVersion(ctx)
	if err != nil || sharedVersion != 3 {
		t.Fatalf("shared secret version=%d err=%v; want 3", sharedVersion, err)
	}
	if err := st.DeleteClusterSecret(ctx, secrets[0].Key, &secrets[0].Version); err != nil {
		t.Fatalf("delete cluster secret: %v", err)
	}
	secrets, err = st.ListClusterSecrets(ctx)
	if err != nil || len(secrets) != 0 {
		t.Fatalf("cluster secrets after delete=%+v err=%v", secrets, err)
	}
	sharedVersion, err = st.GetClusterSecretVersion(ctx)
	if err != nil || sharedVersion != 4 {
		t.Fatalf("shared secret version after delete=%d err=%v; want 4", sharedVersion, err)
	}
}

func TestGeneratedAppSecretsAndCSRFRotation(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx := context.Background()
	if err := st.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatalf("EnsureGeneratedAppSecrets: %v", err)
	}
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		var encoded string
		if err := st.ServerDB.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name=?`, name).Scan(&encoded); err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		secret, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(secret) != 32 {
			t.Fatalf("%s is not a 32-byte base64 secret", name)
		}
	}
	oldCurrent, _, err := st.CSRFTokenSecrets(ctx)
	if err != nil {
		t.Fatalf("read initial CSRF key: %v", err)
	}
	if err := st.RotateCSRFTokenSecret(ctx, time.Hour); err != nil {
		t.Fatalf("RotateCSRFTokenSecret: %v", err)
	}
	current, previous, err := st.CSRFTokenSecrets(ctx)
	if err != nil {
		t.Fatalf("read rotated CSRF keys: %v", err)
	}
	if string(previous) != string(oldCurrent) || string(current) == string(oldCurrent) {
		t.Fatal("rotation did not retain the old key and install a new key")
	}
}

func TestRestoreAppSecretsReplacesSQLiteRows(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx := context.Background()
	if err := st.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	secrets := []AppSecret{
		{Name: "installation_secret", Value: "restored", Version: 3, UpdatedAt: "2026-12-01T00:00:00Z"},
		{Name: "cookie_signing_key", Value: "cookie", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		{Name: "csrf_token_secret", Value: "csrf", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		{Name: "cookie_signing_key_previous", Value: "grace", Version: 2, UpdatedAt: "2026-12-01T00:00:00Z"},
	}
	if err := st.RestoreAppSecrets(ctx, secrets); err != nil {
		t.Fatalf("RestoreAppSecrets: %v", err)
	}
	got, err := st.ExportAppSecrets(ctx)
	if err != nil {
		t.Fatalf("ExportAppSecrets: %v", err)
	}
	if len(got) != len(secrets) {
		t.Fatalf("restored rows = %d, want %d", len(got), len(secrets))
	}
	wantByName := make(map[string]AppSecret, len(secrets))
	for _, secret := range secrets {
		wantByName[secret.Name] = secret
	}
	for _, row := range got {
		if want := wantByName[row.Name]; row != want {
			t.Errorf("restored row %q = %+v, want %+v", row.Name, row, want)
		}
	}
}

func TestRestoreAppSecretsSeedsButPreservesRemoteRows(t *testing.T) {
	st := newSchemaTestStore(t)
	st.driver = "postgres"
	ctx := context.Background()
	first := []AppSecret{
		{Name: "installation_secret", Value: "first", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		{Name: "cookie_signing_key", Value: "cookie", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		{Name: "csrf_token_secret", Value: "csrf", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
	}
	if err := st.RestoreAppSecrets(ctx, first); err != nil {
		t.Fatalf("seed remote application secrets: %v", err)
	}
	second := []AppSecret{
		{Name: "installation_secret", Value: "second", Version: 2, UpdatedAt: "2026-12-01T01:00:00Z"},
		{Name: "cookie_signing_key", Value: "cookie", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		{Name: "csrf_token_secret", Value: "csrf", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
	}
	if err := st.RestoreAppSecrets(ctx, second); err != nil {
		t.Fatalf("preserve remote application secrets: %v", err)
	}
	got, err := st.ExportAppSecrets(ctx)
	if err != nil || len(got) != len(first) {
		t.Fatalf("remote rows after repeated restore = %+v, err=%v", got, err)
	}
	for _, row := range got {
		if row.Name == "installation_secret" && row.Value != "first" {
			t.Fatalf("remote installation secret was overwritten: %+v", row)
		}
	}
}

func TestCSRFTokenSecretRotatesOnlyAfterConfiguredAge(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx := context.Background()
	if err := st.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	initial, _, err := st.CSRFTokenSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rotated, err := st.RotateCSRFTokenSecretIfDue(ctx, now, 180*24*time.Hour, time.Hour)
	if err != nil || rotated {
		t.Fatalf("recent key rotated=%v err=%v, want false", rotated, err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `UPDATE app_secrets SET updated_at=? WHERE name='csrf_token_secret'`, now.Add(-181*24*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	rotated, err = st.RotateCSRFTokenSecretIfDue(ctx, now, 180*24*time.Hour, time.Hour)
	if err != nil || !rotated {
		t.Fatalf("expired key rotated=%v err=%v, want true", rotated, err)
	}
	current, previous, err := st.CSRFTokenSecrets(ctx)
	if err != nil || string(previous) != string(initial) || string(current) == string(initial) {
		t.Fatalf("rotated key state current=%t previous=%t err=%v", string(current) != string(initial), string(previous) == string(initial), err)
	}
}

func TestCookieSigningKeyRotatesAfterNinetyDaysAndRetainsSevenDayGrace(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx := context.Background()
	if err := st.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	initial, previous, err := st.CookieSigningSecrets(ctx)
	if err != nil || len(initial) != 32 || len(previous) != 0 {
		t.Fatalf("initial cookie signing keys current=%d previous=%d err=%v", len(initial), len(previous), err)
	}
	now := time.Now().UTC()
	rotated, err := st.RotateCookieSigningKeyIfDue(ctx, now, 90*24*time.Hour, 7*24*time.Hour)
	if err != nil || rotated {
		t.Fatalf("recent key rotated=%v err=%v, want false", rotated, err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `UPDATE app_secrets SET updated_at=? WHERE name='cookie_signing_key'`, now.Add(-91*24*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	rotated, err = st.RotateCookieSigningKeyIfDue(ctx, now, 90*24*time.Hour, 7*24*time.Hour)
	if err != nil || !rotated {
		t.Fatalf("expired key rotated=%v err=%v, want true", rotated, err)
	}
	current, previous, err := st.CookieSigningSecrets(ctx)
	if err != nil || string(previous) != string(initial) || string(current) == string(initial) {
		t.Fatalf("rotated cookie signing keys currentChanged=%v previousRetained=%v err=%v", string(current) != string(initial), string(previous) == string(initial), err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `UPDATE app_secrets SET value=? WHERE name='cookie_signing_key_previous_until'`, now.Add(-time.Second).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	_, previous, err = st.CookieSigningSecrets(ctx)
	if err != nil || len(previous) != 0 {
		t.Fatalf("expired previous key length=%d err=%v, want no previous key", len(previous), err)
	}
}

func TestCleanupExpiredPreviousAppSecretsRetainsKeysUntilGraceEnds(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, item := range []struct {
		name  string
		until time.Time
	}{{"cookie_signing_key", now.Add(-time.Second)}, {"csrf_token_secret", now.Add(time.Hour)}} {
		for _, row := range []struct{ suffix, value string }{{"_previous", "cHJldmlvdXM="}, {"_previous_until", item.until.Format(time.RFC3339)}} {
			if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO app_secrets(name,value) VALUES(?,?)`, item.name+row.suffix, row.value); err != nil {
				t.Fatal(err)
			}
		}
	}
	removed, err := st.CleanupExpiredPreviousAppSecrets(ctx, now)
	if err != nil || removed != 2 {
		t.Fatalf("CleanupExpiredPreviousAppSecrets() = %d, %v; want 2 removed rows", removed, err)
	}
	var expired, active int
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name LIKE 'cookie_signing_key_previous%'`).Scan(&expired); err != nil {
		t.Fatal(err)
	}
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name LIKE 'csrf_token_secret_previous%'`).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if expired != 0 || active != 2 {
		t.Fatalf("expired previous rows=%d, active previous rows=%d; want 0 and 2", expired, active)
	}
}
