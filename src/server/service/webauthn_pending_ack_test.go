package service

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func TestPendingAcknowledgementActivatesOnlyBoundPasskeyOnce(t *testing.T) {
	svc, st := newWebAuthnTestService(t)
	insertUser(t, st, "1", "alice")
	credentialID, err := svc.saveCredentialWithID("1", "New key", newFakeCredential([]byte("pending-key"), 0), false)
	if err != nil {
		t.Fatalf("save pending passkey: %v", err)
	}
	if _, err := svc.GenerateRecoveryKeys("1"); err != nil {
		t.Fatalf("generate recovery keys: %v", err)
	}
	acknowledgementID, err := svc.CreatePendingAcknowledgement("1", credentialID)
	if err != nil {
		t.Fatalf("create acknowledgement: %v", err)
	}
	if len(acknowledgementID) < 40 {
		t.Fatalf("acknowledgement ID length = %d, want opaque random token", len(acknowledgementID))
	}
	var storedHash string
	if err := st.UsersDB.QueryRow(`SELECT id_hash FROM recovery_acknowledgements WHERE user_type='user' AND user_id=? AND credential_kind='passkey'`, "1").Scan(&storedHash); err != nil {
		t.Fatalf("load acknowledgement hash: %v", err)
	}
	if storedHash == acknowledgementID {
		t.Fatal("stored acknowledgement ID in plaintext")
	}
	if err := svc.ActivatePendingCredential("1", acknowledgementID); err != nil {
		t.Fatalf("activate acknowledged passkey: %v", err)
	}
	if err := svc.ActivatePendingCredential("1", acknowledgementID); !errors.Is(err, ErrPasskeyAcknowledgementInvalid) {
		t.Fatalf("replayed acknowledgement error = %v, want invalid", err)
	}
	credentials, err := svc.GetCredentials("1")
	if err != nil || len(credentials) != 1 || credentials[0].CredentialID != credentialID {
		t.Fatalf("active credentials = %+v, err=%v", credentials, err)
	}
}

func TestRenameCredentialRequiresOwnershipAndActivePasskey(t *testing.T) {
	svc, st := newWebAuthnTestService(t)
	insertUser(t, st, "1", "alice")
	_, err := svc.saveCredentialWithID("1", "Old name", newFakeCredential([]byte("rename-key"), 0), true)
	if err != nil {
		t.Fatalf("save passkey: %v", err)
	}
	credentials, err := svc.GetCredentials("1")
	if err != nil || len(credentials) != 1 {
		t.Fatalf("load passkey: credentials=%+v, err=%v", credentials, err)
	}
	credentialID := credentials[0].ID
	if err := svc.RenameCredential("1", credentialID, "  Laptop  "); err != nil {
		t.Fatalf("rename passkey: %v", err)
	}
	credentials, err = svc.GetCredentials("1")
	if err != nil || len(credentials) != 1 || credentials[0].Name != "Laptop" {
		t.Fatalf("renamed credentials = %+v, err=%v", credentials, err)
	}
	if err := svc.RenameCredential("2", credentialID, "Other"); !errors.Is(err, ErrPasskeyNotFound) {
		t.Fatalf("cross-user passkey rename error = %v, want not found", err)
	}
	if err := svc.RenameCredential("1", credentialID, " "); err == nil {
		t.Fatal("empty passkey name succeeded")
	}
}

func TestPendingAcknowledgementIsBoundToUser(t *testing.T) {
	svc, st := newWebAuthnTestService(t)
	insertUser(t, st, "1", "alice")
	insertUser(t, st, "2", "bob")
	credentialID, err := svc.saveCredentialWithID("1", "New key", newFakeCredential([]byte("alice-key"), 0), false)
	if err != nil {
		t.Fatalf("save pending passkey: %v", err)
	}
	if _, err := svc.GenerateRecoveryKeys("1"); err != nil {
		t.Fatalf("generate recovery keys: %v", err)
	}
	acknowledgementID, err := svc.CreatePendingAcknowledgement("1", credentialID)
	if err != nil {
		t.Fatalf("create acknowledgement: %v", err)
	}
	if err := svc.ActivatePendingCredential("2", acknowledgementID); !errors.Is(err, ErrPasskeyAcknowledgementInvalid) {
		t.Fatalf("cross-user acknowledgement error = %v, want invalid", err)
	}
	if err := svc.ActivatePendingCredential("1", acknowledgementID); err != nil {
		t.Fatalf("owner acknowledgement after rejected cross-user use: %v", err)
	}
}

func TestExpiredAcknowledgementLeavesPendingPasskeyUntilItsExpiry(t *testing.T) {
	svc, st := newWebAuthnTestService(t)
	insertUser(t, st, "1", "alice")
	credentialID, err := svc.saveCredentialWithID("1", "New key", newFakeCredential([]byte("expired-key"), 0), false)
	if err != nil {
		t.Fatalf("save pending passkey: %v", err)
	}
	if _, err := svc.GenerateRecoveryKeys("1"); err != nil {
		t.Fatalf("generate recovery keys: %v", err)
	}
	acknowledgementID, err := svc.CreatePendingAcknowledgement("1", credentialID)
	if err != nil {
		t.Fatalf("create acknowledgement: %v", err)
	}
	hash := sha256.Sum256([]byte(acknowledgementID))
	tokenHash := hex.EncodeToString(hash[:])
	if _, err := st.UsersDB.Exec(`UPDATE recovery_acknowledgements SET expires_at=? WHERE id_hash=?`, time.Now().UTC().Add(-time.Second).Unix(), tokenHash); err != nil {
		t.Fatalf("expire acknowledgement: %v", err)
	}
	if err := svc.ActivatePendingCredential("1", acknowledgementID); !errors.Is(err, ErrPasskeyAcknowledgementExpired) {
		t.Fatalf("expired acknowledgement error = %v, want expired", err)
	}
	pending, err := svc.HasPendingCredentials("1")
	if err != nil || !pending {
		t.Fatalf("pending credential after acknowledgement expiry = %v, err=%v; want pending until credential expiry", pending, err)
	}
	var remaining int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM recovery_acknowledgements WHERE id_hash=?`, tokenHash).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("expired acknowledgement rows = %d, err=%v; want retained until scheduled cleanup", remaining, err)
	}
}
