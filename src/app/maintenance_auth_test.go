package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
)

const maintenanceMFARecoveryPassword = "Primary-Admin-Password-123!"

type maintenanceMFAFixture struct {
	configDir string
	dataDir   string
	logDir    string
	cfg       *config.ServerConfig
	store     *store.Store
	adminID   int64
	key       []byte
}

func newMaintenanceMFAFixture(t *testing.T) *maintenanceMFAFixture {
	t.Helper()
	configDir := t.TempDir()
	dataDir := t.TempDir()
	logDir := filepath.Join(t.TempDir(), "logs")
	key := bytes.Repeat([]byte{0x42}, appcrypto.KeySize)
	if err := config.SetSecretValue(configDir, "security.encryption_key", base64.StdEncoding.EncodeToString(key)); err != nil {
		t.Fatalf("set MFA encryption key: %v", err)
	}
	cfg, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		t.Fatalf("load fixture configuration: %v", err)
	}
	st, err := store.OpenStoreWithRuntimeConfig(cfg.Server.Database, cfg.Server.Cache, configDir, dataDir, cfg.Paths.Backup)
	if err != nil {
		t.Fatalf("open fixture store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close fixture store: %v", err)
		}
	})
	if err := st.SetMFAEncryptionKey(key); err != nil {
		t.Fatalf("configure fixture MFA encryption: %v", err)
	}
	auth := service.NewAuthService(st)
	if err := auth.CreatePrimaryAdmin(t.Context(), "primary", maintenanceMFARecoveryPassword, "primary@example.test"); err != nil {
		t.Fatalf("create primary administrator: %v", err)
	}
	admin, err := auth.GetAdminByUsername(t.Context(), "primary")
	if err != nil {
		t.Fatalf("load primary administrator: %v", err)
	}
	if _, err := service.NewTOTPService(st, key, cfg.Server.Security.RuntimeEncryptionKeyVersion()).EnableTOTPFor("admin", admin.ID, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatalf("enable primary administrator TOTP: %v", err)
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, rp_id, credential_json, state) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, 'active')`, "primary-key", "primary-credential", admin.ID, "Primary key", "public-key", "localhost", `{}`); err != nil {
		t.Fatalf("insert primary administrator passkey: %v", err)
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state) VALUES ('admin', ?, ?, ?, 'active')`, admin.ID, "primary-set", strings.Repeat("a", 64)); err != nil {
		t.Fatalf("insert primary administrator recovery key: %v", err)
	}
	if _, err := service.NewTokenService(st).CreateAPIToken(t.Context(), admin.ID, "admin", "keep", []string{"admin:read"}, nil); err != nil {
		t.Fatalf("create primary administrator token: %v", err)
	}
	return &maintenanceMFAFixture{configDir: configDir, dataDir: dataDir, logDir: logDir, cfg: cfg, store: st, adminID: admin.ID, key: key}
}

func TestPrimaryAdminMFARecoveryPromptAndStatePreservation(t *testing.T) {
	fixture := newMaintenanceMFAFixture(t)
	configBefore, err := os.ReadFile(filepath.Join(fixture.configDir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read fixture secrets: %v", err)
	}
	var output bytes.Buffer
	input := bufio.NewReader(strings.NewReader("mfa\nRESET PRIMARY ADMIN MFA\n"))
	if err := runPrimaryAdminRecovery(t.Context(), fixture.cfg, fixture.configDir, fixture.dataDir, fixture.logDir, input, &output); err != nil {
		t.Fatalf("run primary administrator MFA recovery: %v", err)
	}
	if output.String() != "Primary administrator MFA recovery completed.\n" {
		t.Fatalf("recovery output = %q", output.String())
	}
	for _, table := range []string{"totp_secrets", "passkeys", "recovery_keys"} {
		var count int
		if err := fixture.store.UsersDB.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE user_type='admin' AND user_id=?`, fixture.adminID).Scan(&count); err != nil {
			t.Fatalf("count recovered rows in %s: %v", table, err)
		}
		if count != 0 {
			t.Errorf("primary admin retained %d rows in %s", count, table)
		}
	}
	if err := service.NewAuthService(fixture.store).VerifyAdminPassword(t.Context(), fixture.adminID, maintenanceMFARecoveryPassword); err != nil {
		t.Errorf("MFA recovery changed the primary admin password: %v", err)
	}
	var tokenCount int
	if err := fixture.store.UsersDB.QueryRow(`SELECT COUNT(*) FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='keep'`, fixture.adminID).Scan(&tokenCount); err != nil || tokenCount != 1 {
		t.Errorf("primary admin token count=%d error=%v, want one retained token", tokenCount, err)
	}
	configAfter, err := os.ReadFile(filepath.Join(fixture.configDir, "secrets.yml"))
	if err != nil || !bytes.Equal(configBefore, configAfter) {
		t.Errorf("MFA recovery modified secret configuration: error=%v", err)
	}
	audit, err := os.ReadFile(filepath.Join(fixture.logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read MFA recovery audit event: %v", err)
	}
	var event logger.AuditEvent
	if err := json.Unmarshal(bytes.TrimSpace(audit), &event); err != nil {
		t.Fatalf("decode MFA recovery audit event: %v", err)
	}
	details, _ := event.Details.(map[string]any)
	if event.Event != "admin.mfa_recovered" || details["actor"] != "root" || details["username"] != "primary" {
		t.Errorf("MFA recovery audit event = %+v, want event, root actor, and primary admin", event)
	}
}

func TestPrimaryAdminMFARecoveryConfirmationAndTransactionFailure(t *testing.T) {
	t.Run("confirmation mismatch leaves factors unchanged", func(t *testing.T) {
		fixture := newMaintenanceMFAFixture(t)
		var output bytes.Buffer
		input := bufio.NewReader(strings.NewReader("mfa\nwrong confirmation\n"))
		err := runPrimaryAdminRecovery(t.Context(), fixture.cfg, fixture.configDir, fixture.dataDir, fixture.logDir, input, &output)
		if err == nil || !strings.Contains(err.Error(), "confirmation did not match") {
			t.Fatalf("confirmation error = %v", err)
		}
		assertMaintenanceMFAFactorsPresent(t, fixture)
	})

	t.Run("transaction failure rolls back every factor deletion", func(t *testing.T) {
		fixture := newMaintenanceMFAFixture(t)
		if _, err := fixture.store.UsersDB.Exec(`CREATE TRIGGER reject_primary_passkey_delete BEFORE DELETE ON passkeys BEGIN SELECT RAISE(ABORT, 'injected delete failure'); END`); err != nil {
			t.Fatalf("create transaction failure trigger: %v", err)
		}
		var output bytes.Buffer
		err := recoverPrimaryAdminMFA(t.Context(), fixture.store, fixture.cfg.Server.Security.RuntimeEncryptionKey(), fixture.logDir, &output)
		if err == nil || !strings.Contains(err.Error(), "clear primary administrator MFA factors") {
			t.Fatalf("transaction error = %v", err)
		}
		assertMaintenanceMFAFactorsPresent(t, fixture)
	})
}

func TestPrimaryAdminMFARecoveryRetriesAuditAfterCommittedDeletion(t *testing.T) {
	fixture := newMaintenanceMFAFixture(t)
	blockedLogPath := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blockedLogPath, []byte("occupied"), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := recoverPrimaryAdminMFA(t.Context(), fixture.store, fixture.cfg.Server.Security.RuntimeEncryptionKey(), blockedLogPath, &output); err == nil {
		t.Fatal("MFA recovery succeeded without an audit directory")
	}
	assertMaintenanceMFAFactorsAbsent(t, fixture)
	output.Reset()
	if err := recoverPrimaryAdminMFA(t.Context(), fixture.store, fixture.cfg.Server.Security.RuntimeEncryptionKey(), fixture.logDir, &output); err != nil {
		t.Fatalf("retry MFA recovery after audit-path repair: %v", err)
	}
	if !strings.Contains(output.String(), "MFA recovery completed") {
		t.Fatalf("retry output = %q", output.String())
	}
	audit, err := os.ReadFile(filepath.Join(fixture.logDir, "audit.log"))
	var event logger.AuditEvent
	if err == nil {
		event, err = logger.DecodeAuditLine(bytes.TrimSpace(audit))
	}
	if err != nil || event.Event != "admin.mfa_recovered" {
		t.Fatalf("retry did not append recovery audit event: error=%v", err)
	}
}

func assertMaintenanceMFAFactorsPresent(t *testing.T, fixture *maintenanceMFAFixture) {
	t.Helper()
	assertMaintenanceMFAFactorCount(t, fixture, "totp_secrets", 1)
	assertMaintenanceMFAFactorCount(t, fixture, "passkeys", 1)
	assertMaintenanceMFAFactorCount(t, fixture, "recovery_keys", 11)
}

func assertMaintenanceMFAFactorsAbsent(t *testing.T, fixture *maintenanceMFAFixture) {
	t.Helper()
	assertMaintenanceMFAFactorCount(t, fixture, "totp_secrets", 0)
	assertMaintenanceMFAFactorCount(t, fixture, "passkeys", 0)
	assertMaintenanceMFAFactorCount(t, fixture, "recovery_keys", 0)
}

func assertMaintenanceMFAFactorCount(t *testing.T, fixture *maintenanceMFAFixture, table string, want int) {
	t.Helper()
	var count int
	if err := fixture.store.UsersDB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM `+table+` WHERE user_type='admin' AND user_id=?`, fixture.adminID).Scan(&count); err != nil {
		t.Fatalf("count %s rows: %v", table, err)
	}
	if count != want {
		t.Fatalf("%s count=%d, want %d", table, count, want)
	}
}

func TestAuthorizeModeChangeRequiresRootOrServiceAccountAuthentication(t *testing.T) {
	t.Run("elevated account is allowed", func(t *testing.T) {
		called := false
		if err := authorizeModeChange(true, false, func() error { called = true; return errors.New("unexpected auth") }); err != nil {
			t.Fatalf("authorizeModeChange() error = %v", err)
		}
		if called {
			t.Fatal("elevated account unexpectedly prompted for administrator credentials")
		}
	})
	t.Run("service account authenticates", func(t *testing.T) {
		called := false
		if err := authorizeModeChange(false, true, func() error { called = true; return nil }); err != nil {
			t.Fatalf("authorizeModeChange() error = %v", err)
		}
		if !called {
			t.Fatal("service account did not authenticate")
		}
	})
	t.Run("service account rejects invalid credentials", func(t *testing.T) {
		want := errors.New("invalid credentials")
		if err := authorizeModeChange(false, true, func() error { return want }); !errors.Is(err, want) {
			t.Fatalf("authorizeModeChange() error = %v, want %v", err, want)
		}
	})
	t.Run("unrelated account is rejected", func(t *testing.T) {
		if err := authorizeModeChange(false, false, nil); err == nil {
			t.Fatal("unrelated account was authorized")
		}
	})
	t.Run("service account requires an authenticator", func(t *testing.T) {
		if err := authorizeModeChange(false, true, nil); err == nil {
			t.Fatal("service account was authorized without an authenticator")
		}
	})
}

func TestReadMaintenanceInputPreservesCredentialsFromNonTerminal(t *testing.T) {
	readerPipe, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := readerPipe.Close(); err != nil {
			t.Errorf("close credential reader pipe: %v", err)
		}
	}()
	if _, err := writer.WriteString("operator\ncorrect horse battery staple\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	previous := os.Stdin
	os.Stdin = readerPipe
	t.Cleanup(func() { os.Stdin = previous })
	reader := bufio.NewReader(readerPipe)
	username, err := readMaintenanceInput(reader, "", false)
	if err != nil || username != "operator" {
		t.Fatalf("username = %q, error = %v", username, err)
	}
	password, err := readMaintenanceInput(reader, "", true)
	if err != nil || password != "correct horse battery staple" {
		t.Fatalf("password = %q, error = %v", password, err)
	}
}

func TestIsCaslinkServiceAccount(t *testing.T) {
	for _, test := range []struct {
		username string
		want     bool
	}{
		{username: "caslink", want: true},
		{username: `NT SERVICE\caslink`, want: true},
		{username: "administrator", want: false},
		{username: "", want: false},
	} {
		if got := isCaslinkServiceAccount(test.username); got != test.want {
			t.Errorf("isCaslinkServiceAccount(%q) = %t, want %t", test.username, got, test.want)
		}
	}
}
