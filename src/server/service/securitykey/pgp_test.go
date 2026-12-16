package securitykey

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateAndEncryptReport(t *testing.T) {
	dir := t.TempDir()
	manager, err := NewManager(dir, make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := manager.Generate(context.Background(), "Caslink Security <security@example.invalid>")
	if err != nil {
		t.Fatal(err)
	}
	if len(meta.Fingerprint) != 40 || meta.ExpiresAt.Sub(meta.CreatedAt).Hours() < 24*729 {
		t.Fatalf("unexpected key metadata: %+v", meta)
	}
	public, err := manager.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(public) == 0 {
		t.Fatal("public key is empty")
	}
	plaintext := []byte("security report payload")
	ciphertext, err := manager.EncryptReport(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	got, err := manager.DecryptReport(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(plaintext) {
		t.Fatalf("decrypted report = %q", got)
	}
	for _, name := range []string{publicKeyFile, privateKeyFile} {
		info, err := os.Stat(filepath.Join(dir, "security", name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("%s permissions = %o", name, info.Mode().Perm())
		}
	}
}

func TestRotateUsesDatabaseCommitBeforeFiles(t *testing.T) {
	manager, err := NewManager(t.TempDir(), make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := manager.Generate(ctx, "Caslink Security <security@example.invalid>"); err != nil {
		t.Fatal(err)
	}
	oldCipher, err := manager.EncryptReport([]byte("retained report"))
	if err != nil {
		t.Fatal(err)
	}
	committed := false
	var rotated string
	meta, err := manager.Rotate(ctx, "Caslink Security <security@example.invalid>", func(meta KeyMetadata, transform func(string) (string, error)) error {
		plain, err := manager.DecryptReport(oldCipher)
		if err != nil {
			return err
		}
		if string(plain) != "retained report" {
			t.Fatalf("old report decrypted as %q", plain)
		}
		rotated, err = transform(oldCipher)
		if err != nil {
			return err
		}
		committed = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !committed || meta.LastRotatedAt == nil {
		t.Fatalf("rotation commit metadata missing: %+v", meta)
	}
	plain, err := manager.DecryptReport(rotated)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != "retained report" {
		t.Fatalf("rotated report decrypted as %q", plain)
	}
	if _, err := os.Stat(filepath.Join(manager.dir, retiredPrivate)); err != nil {
		t.Fatalf("retired key missing: %v", err)
	}
}

func TestPrivateKeyExportAndImport(t *testing.T) {
	identity := "Caslink Security <security@example.invalid>"
	secret := []byte("a stable installation secret for import")
	first, err := NewManager(t.TempDir(), secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Generate(context.Background(), identity); err != nil {
		t.Fatal(err)
	}
	private, err := first.ExportPrivate()
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewManager(t.TempDir(), secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := second.ImportPrivate(context.Background(), private, "", identity, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(meta.Fingerprint) != 40 {
		t.Fatalf("imported fingerprint = %q", meta.Fingerprint)
	}
	ciphertext, err := first.EncryptReport([]byte("report encrypted to imported key"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := second.DecryptReport(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if string(plaintext) != "report encrypted to imported key" {
		t.Fatalf("decrypted report = %q", plaintext)
	}
}

func TestRebaseInstallationSecretIsIdempotentAcrossClusterNodes(t *testing.T) {
	dir := t.TempDir()
	previous := bytes.Repeat([]byte{0x21}, 32)
	next := bytes.Repeat([]byte{0x42}, 32)
	rotating, err := NewManager(dir, previous, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotating.Generate(context.Background(), "Caslink Security <security@example.invalid>"); err != nil {
		t.Fatal(err)
	}
	if err := rotating.RebaseInstallationSecret(next); err != nil {
		t.Fatal(err)
	}
	joining, err := NewManager(dir, previous, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := joining.RebaseInstallationSecret(next); err != nil {
		t.Fatalf("rebase already-converged private key: %v", err)
	}
	if _, err := joining.PublicKey(); err != nil {
		t.Fatalf("keypair unavailable after idempotent rebase: %v", err)
	}
}

func TestKeyManagerValidationRecoveryAndDeletion(t *testing.T) {
	if _, err := NewManager(" ", make([]byte, 32), nil); err == nil {
		t.Fatal("empty config directory was accepted")
	}
	if _, err := NewManager(t.TempDir(), make([]byte, 31), nil); err == nil {
		t.Fatal("short installation secret was accepted")
	}
	manager, err := NewManager(t.TempDir(), make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := manager.CurrentMetadata(); err != nil || found {
		t.Fatalf("missing key metadata = (found=%v, err=%v)", found, err)
	}
	if _, err := manager.Generate(context.Background(), ""); err == nil {
		t.Fatal("empty security identity was accepted")
	}
	if _, err := manager.Generate(context.Background(), "<invalid>"); err == nil {
		t.Fatal("invalid security identity was accepted")
	}
	identity := "Caslink Security <security@example.invalid>"
	meta, err := manager.Generate(context.Background(), identity)
	if err != nil {
		t.Fatal(err)
	}
	current, found, err := manager.CurrentMetadata()
	if err != nil || !found || current.Fingerprint != meta.Fingerprint || current.ExpiresAt.IsZero() {
		t.Fatalf("generated key metadata = (%+v, %v, %v)", current, found, err)
	}
	if err := manager.RecoverStagedRotation("different-fingerprint"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{stagedPublic, stagedPrivate} {
		if _, err := os.Stat(filepath.Join(manager.dir, name)); !os.IsNotExist(err) {
			t.Fatalf("uncommitted staged key %s was not discarded: %v", name, err)
		}
	}
	activePublic, err := os.ReadFile(filepath.Join(manager.dir, publicKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	activePrivate, err := os.ReadFile(filepath.Join(manager.dir, privateKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(manager.dir, stagedPublic), activePublic, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(manager.dir, stagedPrivate), activePrivate, 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.RecoverStagedRotation(meta.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.DecryptReport(mustEncryptReport(t, manager, []byte("recovered"))); err != nil {
		t.Fatalf("recovered key cannot decrypt a report: %v", err)
	}
	if err := manager.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, found, err := manager.CurrentMetadata(); err != nil || found {
		t.Fatalf("metadata remained after key deletion: found=%v err=%v", found, err)
	}
	if _, err := manager.PublicKey(); !os.IsNotExist(err) {
		t.Fatalf("public key remains after deletion: %v", err)
	}
}

func TestRotateRollbackAndImportIdentityConfirmation(t *testing.T) {
	identity := "Caslink Security <security@example.invalid>"
	manager, err := NewManager(t.TempDir(), make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	old, err := manager.Generate(context.Background(), identity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Rotate(context.Background(), identity, nil); err == nil {
		t.Fatal("rotation without a database commit callback was accepted")
	}
	commitErr := errors.New("database transaction failed")
	if _, err := manager.Rotate(context.Background(), identity, func(KeyMetadata, func(string) (string, error)) error { return commitErr }); !errors.Is(err, commitErr) {
		t.Fatalf("rotation commit failure = %v", err)
	}
	current, found, err := manager.CurrentMetadata()
	if err != nil || !found || current.Fingerprint != old.Fingerprint {
		t.Fatalf("failed rotation changed the active key: %+v, found=%v err=%v", current, found, err)
	}
	for _, name := range []string{stagedPublic, stagedPrivate} {
		if _, err := os.Stat(filepath.Join(manager.dir, name)); !os.IsNotExist(err) {
			t.Fatalf("failed rotation left staged key %s: %v", name, err)
		}
	}

	private, err := manager.ExportPrivate()
	if err != nil {
		t.Fatal(err)
	}
	importer, err := NewManager(t.TempDir(), make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := importer.ImportPrivate(context.Background(), private, "", "Another Identity <other@example.invalid>", false); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("identity mismatch import error = %v", err)
	}
	if _, err := importer.ImportPrivate(context.Background(), private, "", "Another Identity <other@example.invalid>", true); err != nil {
		t.Fatalf("explicit identity override failed: %v", err)
	}
	if _, err := importer.ImportPrivate(context.Background(), private, "", identity, false); err == nil || !strings.Contains(err.Error(), "keypair already exists") {
		t.Fatalf("import over an existing keypair = %v", err)
	}
}

func mustEncryptReport(t *testing.T, manager *Manager, plaintext []byte) string {
	t.Helper()
	ciphertext, err := manager.EncryptReport(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return ciphertext
}
