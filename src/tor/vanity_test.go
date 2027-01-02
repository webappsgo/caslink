package tor

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateTorKeyProducesConsistentV3Files(t *testing.T) {
	key, err := generateTorKey()
	if err != nil {
		t.Fatal(err)
	}
	if !onionHostRe.MatchString(key.address) {
		t.Fatalf("invalid onion address %q", key.address)
	}
	validated, err := validateTorSecret(key.secret)
	if err != nil {
		t.Fatal(err)
	}
	if validated.address != key.address || !bytes.Equal(validated.public, key.public) {
		t.Fatal("generated Tor key files are inconsistent")
	}
}

func TestVanityStartValidatesAndRejectsRunningSearch(t *testing.T) {
	search := NewVanitySearch(t.TempDir())
	for _, prefix := range []string{"", "a123456", "A", "0"} {
		if err := search.Start(prefix, 1); err == nil {
			t.Errorf("Start(%q) accepted invalid prefix", prefix)
		}
	}
	search.mu.Lock()
	search.state = "running"
	search.prefix = "z"
	search.mu.Unlock()
	if err := search.Start("y", 1); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("Start while search is running error = %v", err)
	}
}

func TestVanityCandidateAndImportValidation(t *testing.T) {
	dataDir := t.TempDir()
	key, err := generateTorKey()
	if err != nil {
		t.Fatal(err)
	}
	search := NewVanitySearch(dataDir)
	if err := search.writeCandidate(key); err != nil {
		t.Fatal(err)
	}
	if _, err := readCandidate(filepath.Join(dataDir, "tor", "vanity", key.address)); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(t.TempDir(), "hs_ed25519_secret_key")
	if err := os.WriteFile(secretFile, key.secret, 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(secretFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Errorf("close imported key archive: %v", err)
		}
	}()
	importedAddress, _, err := ImportKeyArchive(t.TempDir(), file, filepath.Base(secretFile))
	if err != nil {
		t.Fatal(err)
	}
	if importedAddress != key.address {
		t.Fatalf("imported address = %q, want %q", importedAddress, key.address)
	}
}
