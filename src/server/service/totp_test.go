package service

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
)

// computeTOTPCode reimplements RFC 6238/4226 independently of
// generateTOTPCode so the "valid code accepted" test exercises real crypto
// against an independently derived expected value, not a copy of the
// production algorithm.
func computeTOTPCode(t *testing.T, secretB32 string, timeStep int64) string {
	t.Helper()
	secretBytes, err := base32.StdEncoding.DecodeString(strings.ToUpper(secretB32))
	if err != nil {
		t.Fatalf("failed to decode secret: %v", err)
	}
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(timeStep))
	h := hmac.New(sha1.New, secretBytes)
	h.Write(buf)
	hash := h.Sum(nil)
	offset := hash[len(hash)-1] & 0x0F
	truncated := binary.BigEndian.Uint32(hash[offset:offset+4]) & 0x7FFFFFFF
	return fmt.Sprintf("%06d", truncated%1000000)
}

func TestTOTPEncryptionKeyRefreshIsConcurrentSafe(t *testing.T) {
	service := NewTOTPService(nil, make([]byte, 32), 1)
	var group sync.WaitGroup
	for worker := 0; worker < 6; worker++ {
		group.Add(1)
		go func(worker int) {
			defer group.Done()
			for iteration := 0; iteration < 200; iteration++ {
				if worker == 0 {
					if err := service.SetEncryptionKey(bytes.Repeat([]byte{byte(iteration%255 + 1)}, 32), iteration+1); err != nil {
						t.Errorf("SetEncryptionKey: %v", err)
						return
					}
					continue
				}
				stored, version, err := service.encryptSecret("concurrent-secret")
				if err != nil || stored == "" || version < 1 {
					t.Errorf("encryptSecret() = %q, version %d, error %v", stored, version, err)
					return
				}
			}
		}(worker)
	}
	group.Wait()
}

func TestTOTPReadDuringEncryptionKeyGraceReencryptsSecret(t *testing.T) {
	st := newFullSchemaStore(t)
	previous := bytes.Repeat([]byte{0x13}, 32)
	current := bytes.Repeat([]byte{0x73}, 32)
	plaintext := "JBSWY3DPEHPK3PXP"
	oldCiphertext, err := appcrypto.EncryptGCM(previous, []byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	writtenPrevious, err := appcrypto.EncryptGCM(current, previous)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range [][2]string{
		{"encryption_key_previous", "enc:v1:" + writtenPrevious},
		{"encryption_key_previous_until", time.Now().UTC().Add(time.Hour).Format(time.RFC3339)},
	} {
		if _, err := st.ServerDB.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, row[0], row[1], time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO totp_secrets(user_type,user_id,secret,state) VALUES('user',8,?,'active')`, "enc:v1:"+oldCiphertext); err != nil {
		t.Fatal(err)
	}
	svc := NewTOTPService(st, current, 2)
	got, err := svc.GetTOTPSecretFor("user", 8)
	if err != nil || got != plaintext {
		t.Fatalf("GetTOTPSecretFor() = %q, %v; want previous-key secret", got, err)
	}
	var upgraded string
	if err := st.UsersDB.QueryRow(`SELECT secret FROM totp_secrets WHERE user_type='user' AND user_id=8`).Scan(&upgraded); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(upgraded, "enc:v1:") {
		t.Fatalf("upgraded TOTP envelope = %q", upgraded)
	}
	decoded, err := appcrypto.DecryptGCM(current, strings.TrimPrefix(upgraded, "enc:v1:"))
	if err != nil || string(decoded) != plaintext {
		t.Fatalf("upgraded TOTP plaintext=%q error=%v", decoded, err)
	}
}

// testEncryptionKey returns a real 32-byte AES-256-GCM key via the same
// generate/decode path production config loading uses.
func testEncryptionKey(t *testing.T) []byte {
	t.Helper()
	encoded, err := appcrypto.GenerateKey()
	if err != nil {
		t.Fatalf("appcrypto.GenerateKey failed: %v", err)
	}
	key, err := appcrypto.DecodeKey(encoded)
	if err != nil {
		t.Fatalf("appcrypto.DecodeKey failed: %v", err)
	}
	return key
}

func TestGenerateTOTPSecret(t *testing.T) {
	svc := NewTOTPService(newFullSchemaStore(t), nil, 0)

	secret, err := svc.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	if secret == "" {
		t.Fatal("expected non-empty secret")
	}
	if strings.Contains(secret, "=") {
		t.Error("secret should have padding stripped")
	}
	if _, err := base32.StdEncoding.DecodeString(secret); err != nil {
		t.Errorf("secret is not valid base32: %v", err)
	}

	secret2, err := svc.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	if secret == secret2 {
		t.Error("expected two calls to produce different secrets")
	}
}

func TestGenerateRecoveryKeys(t *testing.T) {
	svc := NewTOTPService(newFullSchemaStore(t), nil, 0)

	keys, err := svc.GenerateRecoveryKeys()
	if err != nil {
		t.Fatalf("GenerateRecoveryKeys failed: %v", err)
	}
	if len(keys) != 10 {
		t.Fatalf("len(keys) = %d, want 10", len(keys))
	}

	seen := make(map[string]bool, len(keys))
	for _, k := range keys {
		if len(k) != 13 || k[8] != '-' {
			t.Errorf("key %q does not match {8-hex}-{4-hex} format", k)
		}
		if seen[k] {
			t.Errorf("duplicate recovery key: %q", k)
		}
		seen[k] = true
	}
}

func TestRegenerateRecoveryKeysForReplacesOldKeysOnlyForEnabledAccount(t *testing.T) {
	svc := NewTOTPService(newFullSchemaStore(t), testEncryptionKey(t), 1)
	secret, err := svc.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	oldKeys, err := svc.EnableTOTPFor("user", 1, secret)
	if err != nil {
		t.Fatalf("EnableTOTPFor: %v", err)
	}
	newKeys, err := svc.RegenerateRecoveryKeysFor("user", 1)
	if err != nil {
		t.Fatalf("RegenerateRecoveryKeysFor: %v", err)
	}
	if len(newKeys) != 10 {
		t.Fatalf("got %d replacement keys, want 10", len(newKeys))
	}
	if err := svc.UseRecoveryKeyFor("user", 1, oldKeys[0]); err == nil {
		t.Fatal("old recovery key remained valid after regeneration")
	}
	if err := svc.UseRecoveryKeyFor("user", 1, newKeys[0]); err != nil {
		t.Fatalf("new recovery key was not accepted: %v", err)
	}
	if _, err := svc.RegenerateRecoveryKeysFor("user", 2); err == nil {
		t.Fatal("regenerated keys for an account without enabled TOTP")
	}
}

func TestHashAndVerifyRecoveryKey(t *testing.T) {
	svc := NewTOTPService(newFullSchemaStore(t), nil, 0)

	const key = "a1b2c3d4-e5f6"
	hash, err := svc.HashRecoveryKey(key)
	if err != nil {
		t.Fatalf("HashRecoveryKey failed: %v", err)
	}
	if len(hash) != 64 {
		t.Fatalf("SHA-256 recovery-key hash length=%d, want 64 hex characters", len(hash))
	}

	if !svc.VerifyRecoveryKey(key, hash) {
		t.Error("VerifyRecoveryKey returned false for correct key")
	}

	// Case-insensitive per PART 23.
	if !svc.VerifyRecoveryKey(strings.ToUpper(key), hash) {
		t.Error("VerifyRecoveryKey should be case-insensitive")
	}

	// Leading/trailing whitespace is trimmed before comparison.
	if !svc.VerifyRecoveryKey("  "+key+"  ", hash) {
		t.Error("VerifyRecoveryKey should trim surrounding whitespace")
	}

	if svc.VerifyRecoveryKey("wrong-key-000", hash) {
		t.Error("VerifyRecoveryKey returned true for wrong key")
	}
}

func TestGenerateQRCodeURL(t *testing.T) {
	svc := NewTOTPService(newFullSchemaStore(t), nil, 0)

	url := svc.GenerateQRCodeURL("JBSWY3DPEHPK3PXP", "Caslink", "user@caslink.test")

	if !strings.HasPrefix(url, "otpauth://totp/") {
		t.Errorf("URL %q does not have expected otpauth prefix", url)
	}
	if !strings.Contains(url, "secret=JBSWY3DPEHPK3PXP") {
		t.Errorf("URL %q missing expected secret param", url)
	}
	if !strings.Contains(url, "issuer=Caslink") {
		t.Errorf("URL %q missing expected issuer param", url)
	}
}

func TestVerifyTOTPCode(t *testing.T) {
	svc := NewTOTPService(newFullSchemaStore(t), nil, 0)

	secret, err := svc.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	currentStep := time.Now().Unix() / 30

	t.Run("current-step code is accepted", func(t *testing.T) {
		code := computeTOTPCode(t, secret, currentStep)
		if !svc.VerifyTOTPCode(secret, code) {
			t.Error("expected current-step code to verify")
		}
	})

	t.Run("code from one step earlier is accepted (clock drift window)", func(t *testing.T) {
		code := computeTOTPCode(t, secret, currentStep-1)
		if !svc.VerifyTOTPCode(secret, code) {
			t.Error("expected code from -1 step to verify within drift window")
		}
	})

	t.Run("code from one step later is accepted (clock drift window)", func(t *testing.T) {
		code := computeTOTPCode(t, secret, currentStep+1)
		if !svc.VerifyTOTPCode(secret, code) {
			t.Error("expected code from +1 step to verify within drift window")
		}
	})

	t.Run("code from two steps earlier is rejected (outside drift window)", func(t *testing.T) {
		code := computeTOTPCode(t, secret, currentStep-2)
		if svc.VerifyTOTPCode(secret, code) {
			t.Error("expected code from -2 steps to be rejected")
		}
	})

	t.Run("wrong code rejected", func(t *testing.T) {
		code := computeTOTPCode(t, secret, currentStep)
		wrong := "000000"
		if code == wrong {
			wrong = "111111"
		}
		if svc.VerifyTOTPCode(secret, wrong) {
			t.Error("expected mismatched code to be rejected")
		}
	})

	t.Run("wrong length code rejected", func(t *testing.T) {
		if svc.VerifyTOTPCode(secret, "12345") {
			t.Error("expected 5-digit code to be rejected")
		}
		if svc.VerifyTOTPCode(secret, "1234567") {
			t.Error("expected 7-digit code to be rejected")
		}
	})

	t.Run("empty code rejected", func(t *testing.T) {
		if svc.VerifyTOTPCode(secret, "") {
			t.Error("expected empty code to be rejected")
		}
	})

	t.Run("malformed base32 secret rejected, not a panic", func(t *testing.T) {
		if svc.VerifyTOTPCode("not-valid-base32!!!", "123456") {
			t.Error("expected malformed secret to fail verification")
		}
	})

	t.Run("secret is case-insensitive", func(t *testing.T) {
		code := computeTOTPCode(t, secret, currentStep)
		if !svc.VerifyTOTPCode(strings.ToLower(secret), code) {
			t.Error("expected lowercase secret to still verify")
		}
	})
}

func TestEnableDisableAndHasTOTP(t *testing.T) {
	st := newFullSchemaStore(t)
	key := testEncryptionKey(t)
	svc := NewTOTPService(st, key, 1)

	const userID = int64(1)

	if svc.HasTOTP(userID) {
		t.Error("expected HasTOTP to be false before enabling")
	}

	secret, err := svc.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}

	recoveryKeys, err := svc.EnableTOTP(userID, secret)
	if err != nil {
		t.Fatalf("EnableTOTP failed: %v", err)
	}
	if len(recoveryKeys) != 10 {
		t.Fatalf("len(recoveryKeys) = %d, want 10", len(recoveryKeys))
	}

	if !svc.HasTOTP(userID) {
		t.Error("expected HasTOTP to be true after enabling")
	}

	t.Run("stored secret round-trips through encryption", func(t *testing.T) {
		got, err := svc.GetTOTPSecret(userID)
		if err != nil {
			t.Fatalf("GetTOTPSecret failed: %v", err)
		}
		if got != secret {
			t.Error("decrypted secret does not match the original secret")
		}
	})

	t.Run("stored secret is not persisted as plaintext when a key is configured", func(t *testing.T) {
		var stored string
		if err := st.UsersDB.QueryRow(
			`SELECT secret FROM totp_secrets WHERE user_type = 'user' AND user_id = ?`, userID,
		).Scan(&stored); err != nil {
			t.Fatalf("failed to read stored secret: %v", err)
		}
		if stored == secret {
			t.Error("secret was stored in plaintext despite an encryption key being configured")
		}
	})

	t.Run("remaining recovery key count starts at 10", func(t *testing.T) {
		n, err := svc.GetRemainingRecoveryKeyCount(userID)
		if err != nil {
			t.Fatalf("GetRemainingRecoveryKeyCount failed: %v", err)
		}
		if n != 10 {
			t.Errorf("remaining count = %d, want 10", n)
		}
	})

	t.Run("valid TOTP code accepted after enabling", func(t *testing.T) {
		code := computeTOTPCode(t, secret, time.Now().Unix()/30)
		if !svc.VerifyTOTPCode(secret, code) {
			t.Error("expected valid code to verify after enabling")
		}
	})

	t.Run("recovery key can be used exactly once", func(t *testing.T) {
		key := recoveryKeys[0]
		if err := svc.UseRecoveryKey(userID, key); err != nil {
			t.Fatalf("UseRecoveryKey failed on first use: %v", err)
		}
		if err := svc.UseRecoveryKey(userID, key); err == nil {
			t.Error("expected second use of the same recovery key to fail")
		}

		n, err := svc.GetRemainingRecoveryKeyCount(userID)
		if err != nil {
			t.Fatalf("GetRemainingRecoveryKeyCount failed: %v", err)
		}
		if n != 9 {
			t.Errorf("remaining count = %d, want 9 after consuming one key", n)
		}
	})

	t.Run("unknown recovery key rejected", func(t *testing.T) {
		if err := svc.UseRecoveryKey(userID, "ffffffff-ffff"); err == nil {
			t.Error("expected unknown recovery key to be rejected")
		}
	})

	t.Run("recovery key use is case-insensitive", func(t *testing.T) {
		key := strings.ToUpper(recoveryKeys[1])
		if err := svc.UseRecoveryKey(userID, key); err != nil {
			t.Fatalf("UseRecoveryKey failed for uppercase key: %v", err)
		}
	})

	t.Run("disable removes the TOTP row and HasTOTP becomes false", func(t *testing.T) {
		if err := svc.DisableTOTP(userID); err != nil {
			t.Fatalf("DisableTOTP failed: %v", err)
		}
		if svc.HasTOTP(userID) {
			t.Error("expected HasTOTP to be false after disabling")
		}
		if _, err := svc.GetTOTPSecret(userID); err == nil {
			t.Error("expected GetTOTPSecret to fail after disabling")
		}
	})

	t.Run("UseRecoveryKey fails once 2FA is disabled", func(t *testing.T) {
		if err := svc.UseRecoveryKey(userID, recoveryKeys[2]); err == nil {
			t.Error("expected UseRecoveryKey to fail with no active 2FA")
		}
	})
}

func TestEnableTOTPWithoutEncryptionKeyFailsClosed(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewTOTPService(st, nil, 0)
	secret, err := svc.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnableTOTP(2, secret); err == nil {
		t.Fatal("TOTP enrollment succeeded without an encryption key")
	}
	var count int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM totp_secrets WHERE user_type='user' AND user_id=2`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("unencrypted TOTP rows=%d, want 0", count)
	}
}

func TestGetTOTPSecretEncryptedWithoutKeyConfiguredErrors(t *testing.T) {
	st := newFullSchemaStore(t)
	key := testEncryptionKey(t)

	// Enable with an encryption key present so the row is stored encrypted.
	enableSvc := NewTOTPService(st, key, 1)
	const userID = int64(3)
	secret, err := enableSvc.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	if _, err := enableSvc.EnableTOTP(userID, secret); err != nil {
		t.Fatalf("EnableTOTP failed: %v", err)
	}

	// A service instance with no encryption key must fail to decrypt rather
	// than return a corrupted or empty secret.
	readSvc := NewTOTPService(st, nil, 0)
	if _, err := readSvc.GetTOTPSecret(userID); err == nil {
		t.Error("expected GetTOTPSecret to fail when the encryption key is missing")
	}
}

func TestEnableTOTPOverwritesExistingSecret(t *testing.T) {
	st := newFullSchemaStore(t)
	key := testEncryptionKey(t)
	svc := NewTOTPService(st, key, 1)

	const userID = int64(4)
	firstSecret, err := svc.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	if _, err := svc.EnableTOTP(userID, firstSecret); err != nil {
		t.Fatalf("first EnableTOTP failed: %v", err)
	}

	secondSecret, err := svc.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	if secondSecret == firstSecret {
		t.Skip("generated identical secrets, cannot verify overwrite")
	}
	newKeys, err := svc.EnableTOTP(userID, secondSecret)
	if err != nil {
		t.Fatalf("second EnableTOTP failed: %v", err)
	}
	if len(newKeys) != 10 {
		t.Fatalf("len(newKeys) = %d, want 10", len(newKeys))
	}

	got, err := svc.GetTOTPSecret(userID)
	if err != nil {
		t.Fatalf("GetTOTPSecret failed: %v", err)
	}
	if got != secondSecret {
		t.Error("expected re-enabling to overwrite the stored secret")
	}

	// Only one row should exist per (user_type, user_id) per the UNIQUE
	// constraint and ON CONFLICT DO UPDATE clause.
	var count int
	if err := st.UsersDB.QueryRow(
		`SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'user' AND user_id = ?`, userID,
	).Scan(&count); err != nil {
		t.Fatalf("failed to count totp_secrets rows: %v", err)
	}
	if count != 1 {
		t.Errorf("totp_secrets row count = %d, want 1", count)
	}
}

func TestGetRemainingRecoveryKeyCountForPasskeyOnlyAccount(t *testing.T) {
	st := newFullSchemaStore(t)
	if _, err := st.UsersDB.Exec(`INSERT INTO users(id,username,email,password_hash) VALUES(999,'passkey-only','passkey-only@example.test','hash')`); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 10; index++ {
		if _, err := st.UsersDB.Exec(`INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state) VALUES('user',999,'passkey-set',?,'active')`, fmt.Sprintf("key-hash-%d", index)); err != nil {
			t.Fatal(err)
		}
	}
	svc := NewTOTPService(st, nil, 0)
	if count, err := svc.GetRemainingRecoveryKeyCount(999); err != nil || count != 10 {
		t.Fatalf("passkey-only recovery key count=%d error=%v, want 10", count, err)
	}
}

func TestHasTOTPUnknownUser(t *testing.T) {
	svc := NewTOTPService(newFullSchemaStore(t), nil, 0)

	if svc.HasTOTP(12345) {
		t.Error("expected HasTOTP to be false for unknown user")
	}
}

func TestAdminTOTPSetupSecretPersistsAndEnables(t *testing.T) {
	st := newFullSchemaStore(t)
	if _, err := st.UsersDB.Exec(`INSERT INTO admins(id,username,email,password_hash) VALUES(23,'totp-admin','totp-admin@example.test','hash')`); err != nil {
		t.Fatal(err)
	}
	key := testEncryptionKey(t)
	first := NewTOTPService(st, key, 1)
	secret, err := first.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err = first.StorePendingTOTPFor("admin", 23, secret); err != nil {
		t.Fatal(err)
	}
	second := NewTOTPService(st, key, 1)
	pending, err := second.GetPendingTOTPFor("admin", 23)
	if err != nil || pending != secret {
		t.Fatalf("shared pending TOTP secret = %q, err=%v", pending, err)
	}
	keys, err := second.EnableTOTPFor("admin", 23, secret)
	if err != nil {
		t.Fatalf("enable admin TOTP: %v", err)
	}
	if len(keys) != 10 {
		t.Fatalf("generated %d recovery keys, want 10", len(keys))
	}
	var enabled bool
	if err = st.UsersDB.QueryRow(`SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type='admin' AND user_id=? AND state='active')`, 23).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if !enabled {
		t.Fatal("admin TOTP state was not enabled")
	}
	if err = second.DisableTOTPFor("admin", 23); err != nil {
		t.Fatalf("disable admin TOTP: %v", err)
	}
	if err = st.UsersDB.QueryRow(`SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type='admin' AND user_id=? AND state='active')`, 23).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Fatal("admin TOTP state remained enabled after disable")
	}
}

func TestAdminTOTPActivationWaitsForRecoveryKeyAcknowledgement(t *testing.T) {
	st := newFullSchemaStore(t)
	if _, err := st.UsersDB.Exec(`INSERT INTO admins(id,username,email,password_hash) VALUES(24,'mfa-admin','mfa-admin@example.test','hash')`); err != nil {
		t.Fatal(err)
	}
	svc := NewTOTPService(st, testEncryptionKey(t), 1)
	secret, err := svc.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.StorePendingTOTPFor("admin", 24, secret); err != nil {
		t.Fatal(err)
	}
	keys, err := svc.PrepareTOTPActivationFor("admin", 24, secret)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 10 {
		t.Fatalf("recovery key count=%d", len(keys))
	}
	acknowledgementID, err := svc.CreateTOTPActivationAcknowledgement("admin", 24)
	if err != nil {
		t.Fatal(err)
	}
	var enabled bool
	if err = st.UsersDB.QueryRow(`SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type='admin' AND user_id=24 AND state='active')`).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Fatal("TOTP activated before recovery keys were acknowledged")
	}
	if err = svc.ConfirmTOTPActivationByAcknowledgement("admin", 24, acknowledgementID); err != nil {
		t.Fatal(err)
	}
	if err = st.UsersDB.QueryRow(`SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type='admin' AND user_id=24 AND state='active')`).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if !enabled {
		t.Fatal("TOTP not activated after recovery key acknowledgement")
	}
}

func TestPendingTOTPSetupExpiresAfterFifteenMinutes(t *testing.T) {
	st := newFullSchemaStore(t)
	if _, err := st.UsersDB.Exec(`INSERT INTO users(id,username,email,password_hash) VALUES(25,'pending-user','pending@example.test','hash')`); err != nil {
		t.Fatal(err)
	}
	svc := NewTOTPService(st, testEncryptionKey(t), 1)
	secret, err := svc.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.StorePendingTOTPFor("user", 25, secret); err != nil {
		t.Fatal(err)
	}
	if _, err = st.UsersDB.Exec(`UPDATE totp_secrets SET pending_expires_at=strftime('%s','now')-1 WHERE user_type='user' AND user_id=25`); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.GetPendingTOTPFor("user", 25); err == nil {
		t.Fatal("expired pending TOTP setup was returned")
	}
	var count int
	if err = st.UsersDB.QueryRow(`SELECT COUNT(*) FROM totp_secrets WHERE user_type='user' AND user_id=25`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expired pending TOTP row count=%d, want 0", count)
	}
}

func TestTOTPActivationAcknowledgementIsHashedBoundAndOneUse(t *testing.T) {
	st := newFullSchemaStore(t)
	for _, user := range []struct {
		id       int
		username string
	}{
		{31, "totp-alice"},
		{32, "totp-bob"},
	} {
		if _, err := st.UsersDB.Exec(`INSERT INTO users(id,username,email,password_hash) VALUES(?,?,?,?)`, user.id, user.username, user.username+"@example.test", "hash"); err != nil {
			t.Fatalf("insert user %d: %v", user.id, err)
		}
	}
	svc := NewTOTPService(st, testEncryptionKey(t), 1)
	secret, err := svc.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.StorePendingTOTPFor("user", 31, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PrepareTOTPActivationFor("user", 31, secret); err != nil {
		t.Fatal(err)
	}
	acknowledgementID, err := svc.CreateTOTPActivationAcknowledgement("user", 31)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(acknowledgementID))
	idHash := hex.EncodeToString(hash[:])
	var storedHash string
	if err := st.UsersDB.QueryRow(`SELECT id_hash FROM recovery_acknowledgements WHERE user_type='user' AND user_id=31 AND credential_kind='totp'`).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash != idHash || storedHash == acknowledgementID {
		t.Fatal("acknowledgement was not stored as its SHA-256 hash")
	}
	if err := svc.ConfirmTOTPActivationByAcknowledgement("user", 32, acknowledgementID); !errors.Is(err, ErrTOTPActivationAcknowledgementInvalid) {
		t.Fatalf("cross-user acknowledgement error = %v, want invalid", err)
	}
	var enabled bool
	if err := st.UsersDB.QueryRow(`SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type='user' AND user_id=31 AND state='active')`).Scan(&enabled); err != nil || enabled {
		t.Fatalf("TOTP enabled before owner acknowledgement: enabled=%t err=%v", enabled, err)
	}
	if err := svc.ConfirmTOTPActivationByAcknowledgement("user", 31, acknowledgementID); err != nil {
		t.Fatalf("owner acknowledgement: %v", err)
	}
	if err := svc.ConfirmTOTPActivationByAcknowledgement("user", 31, acknowledgementID); !errors.Is(err, ErrTOTPActivationAcknowledgementInvalid) {
		t.Fatalf("replayed acknowledgement error = %v, want invalid", err)
	}
	if err := st.UsersDB.QueryRow(`SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type='user' AND user_id=31 AND state='active')`).Scan(&enabled); err != nil || !enabled {
		t.Fatalf("TOTP not enabled after acknowledgement: enabled=%t err=%v", enabled, err)
	}
}

func TestExpiredTOTPActivationAcknowledgementFailsAndDiscardsSetup(t *testing.T) {
	st := newFullSchemaStore(t)
	if _, err := st.UsersDB.Exec(`INSERT INTO users(id,username,email,password_hash) VALUES(33,'totp-expired','expired@example.test','hash')`); err != nil {
		t.Fatal(err)
	}
	svc := NewTOTPService(st, testEncryptionKey(t), 1)
	secret, err := svc.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.StorePendingTOTPFor("user", 33, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PrepareTOTPActivationFor("user", 33, secret); err != nil {
		t.Fatal(err)
	}
	acknowledgementID, err := svc.CreateTOTPActivationAcknowledgement("user", 33)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(acknowledgementID))
	idHash := hex.EncodeToString(hash[:])
	if _, err := st.UsersDB.Exec(`UPDATE recovery_acknowledgements SET expires_at=? WHERE id_hash=?`, time.Now().UTC().Add(-time.Second).Unix(), idHash); err != nil {
		t.Fatal(err)
	}
	if err := svc.ConfirmTOTPActivationByAcknowledgement("user", 33, acknowledgementID); !errors.Is(err, ErrTOTPActivationAcknowledgementExpired) {
		t.Fatalf("expired acknowledgement error = %v, want expired", err)
	}
	var setupCount, ackCount int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM totp_secrets WHERE user_type='user' AND user_id=33`).Scan(&setupCount); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM recovery_acknowledgements WHERE id_hash=? AND credential_kind='totp'`, idHash).Scan(&ackCount); err != nil {
		t.Fatal(err)
	}
	if setupCount != 1 || ackCount != 1 {
		t.Fatalf("expired acknowledgement changed pending state: setup=%d acknowledgement=%d", setupCount, ackCount)
	}
}

func TestTOTPActivationAcknowledgementCannotMatchSameSecondReplacement(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(fmt.Sprintf("expired_%t", expired), func(t *testing.T) {
			st := newFullSchemaStore(t)
			if _, err := st.UsersDB.Exec(`INSERT INTO users(id,username,email,password_hash) VALUES(34,'totp-replaced','replaced@example.test','hash')`); err != nil {
				t.Fatal(err)
			}
			svc := NewTOTPService(st, testEncryptionKey(t), 1)
			oldSecret, err := svc.GenerateTOTPSecret()
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.StorePendingTOTPFor("user", 34, oldSecret); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.PrepareTOTPActivationFor("user", 34, oldSecret); err != nil {
				t.Fatal(err)
			}
			acknowledgementID, err := svc.CreateTOTPActivationAcknowledgement("user", 34)
			if err != nil {
				t.Fatal(err)
			}
			hash := sha256.Sum256([]byte(acknowledgementID))
			idHash := hex.EncodeToString(hash[:])
			if expired {
				if _, err := st.UsersDB.Exec(`UPDATE recovery_acknowledgements SET expires_at=? WHERE id_hash=?`, time.Now().UTC().Add(-time.Second).Unix(), idHash); err != nil {
					t.Fatal(err)
				}
			}
			newSecret, err := svc.GenerateTOTPSecret()
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.StorePendingTOTPFor("user", 34, newSecret); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.PrepareTOTPActivationFor("user", 34, newSecret); err != nil {
				t.Fatal(err)
			}
			if err := svc.ConfirmTOTPActivationByAcknowledgement("user", 34, acknowledgementID); !errors.Is(err, ErrTOTPActivationAcknowledgementInvalid) {
				t.Fatalf("old acknowledgement error = %v, want invalid", err)
			}
			var enabled bool
			if err := st.UsersDB.QueryRow(`SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type='user' AND user_id=34 AND state='active')`).Scan(&enabled); err != nil || enabled {
				t.Fatalf("replacement TOTP enabled by old acknowledgement: enabled=%t err=%v", enabled, err)
			}
			var storedSecret string
			var setupCount, ackCount int
			if err := st.UsersDB.QueryRow(`SELECT secret FROM totp_secrets WHERE user_type='user' AND user_id=34 AND state!='active'`).Scan(&storedSecret); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(storedSecret, "enc:v1:") {
				t.Fatal("replacement pending TOTP secret is missing its encryption envelope")
			}
			if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM totp_secrets WHERE user_type='user' AND user_id=34`).Scan(&setupCount); err != nil {
				t.Fatal(err)
			}
			if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM recovery_acknowledgements WHERE id_hash=? AND credential_kind='totp'`, idHash).Scan(&ackCount); err != nil {
				t.Fatal(err)
			}
			if setupCount != 1 || ackCount != 0 {
				t.Fatalf("replacement state counts: setup=%d acknowledgement=%d, want 1 and 0", setupCount, ackCount)
			}
		})
	}
}

func TestTOTPActivationAcknowledgementBindsRecoveryKeySet(t *testing.T) {
	st := newFullSchemaStore(t)
	if _, err := st.UsersDB.Exec(`INSERT INTO users(id,username,email,password_hash) VALUES(35,'totp-keys-replaced','keys-replaced@example.test','hash')`); err != nil {
		t.Fatal(err)
	}
	svc := NewTOTPService(st, testEncryptionKey(t), 1)
	secret, err := svc.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.StorePendingTOTPFor("user", 35, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PrepareTOTPActivationFor("user", 35, secret); err != nil {
		t.Fatal(err)
	}
	acknowledgementID, err := svc.CreateTOTPActivationAcknowledgement("user", 35)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`UPDATE recovery_keys SET key_hash='tampered-recovery-key-hash' WHERE id=(SELECT MIN(id) FROM recovery_keys WHERE user_type='user' AND user_id=35 AND state='pending_ack')`); err != nil {
		t.Fatal(err)
	}
	if err := svc.ConfirmTOTPActivationByAcknowledgement("user", 35, acknowledgementID); !errors.Is(err, ErrTOTPActivationAcknowledgementInvalid) {
		t.Fatalf("acknowledgment after recovery-key replacement = %v, want invalid", err)
	}
	var enabled bool
	if err := st.UsersDB.QueryRow(`SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type='user' AND user_id=35 AND state='active')`).Scan(&enabled); err != nil || enabled {
		t.Fatalf("replaced recovery set activated TOTP: enabled=%t err=%v", enabled, err)
	}
}

func TestDiscardPendingTOTPInvalidatesPriorAcknowledgement(t *testing.T) {
	st := newFullSchemaStore(t)
	if _, err := st.UsersDB.Exec(`INSERT INTO users(id,username,email,password_hash) VALUES(36,'totp-discarded','discarded@example.test','hash')`); err != nil {
		t.Fatal(err)
	}
	svc := NewTOTPService(st, testEncryptionKey(t), 1)
	secret, err := svc.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.StorePendingTOTPFor("user", 36, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PrepareTOTPActivationFor("user", 36, secret); err != nil {
		t.Fatal(err)
	}
	acknowledgementID, err := svc.CreateTOTPActivationAcknowledgement("user", 36)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.DiscardPendingTOTPFor("user", 36); err != nil {
		t.Fatal(err)
	}
	if err := svc.ConfirmTOTPActivationByAcknowledgement("user", 36, acknowledgementID); !errors.Is(err, ErrTOTPActivationAcknowledgementInvalid) {
		t.Fatalf("discarded setup acknowledgment error=%v, want invalid", err)
	}
	var count int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM totp_secrets WHERE user_type='user' AND user_id=36`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("pending TOTP rows=%d err=%v, want 0", count, err)
	}
}
