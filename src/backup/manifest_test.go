package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeManifestArchive(t *testing.T, path string, manifest []byte) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(file)
	tarWriter := tar.NewWriter(gz)
	if err := tarWriter.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0600, Size: int64(len(manifest)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tarWriter.Write(manifest); err != nil {
		t.Fatal(err)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestReadEmbeddedManifestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "archive.tar.gz")
	want := Manifest{
		Version:          "1.0.0",
		CreatedAt:        "2026-01-01T00:00:00Z",
		CreatedBy:        "administrator",
		AppVersion:       "1.2.3",
		Contents:         []string{"config/", "data/"},
		Encrypted:        true,
		EncryptionMethod: EncryptionMethod,
		Type:             "full",
		SnapshotAt:       "2026-01-01T00:00:00Z",
		Files:            []FileEntry{{Path: "config/server.yml", Size: 5, MTime: 1767225600, SHA256: strings.Repeat("a", 64)}},
	}
	want.SHA256 = manifestChecksum(want.Files)
	raw, err := encodeManifest(want)
	if err != nil {
		t.Fatal(err)
	}
	writeManifestArchive(t, path, raw)

	got, err := readManifest(path)
	if err != nil {
		t.Fatalf("read embedded manifest: %v", err)
	}
	if got.Version != want.Version || got.CreatedBy != want.CreatedBy || got.SHA256 != want.SHA256 || !bytes.Equal(mustJSON(t, got), mustJSON(t, want)) {
		t.Fatalf("readManifest() = %+v, want %+v", got, want)
	}
	if _, err := os.Stat(path + ".manifest.json"); !os.IsNotExist(err) {
		t.Fatalf("unexpected sidecar manifest: err=%v", err)
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestReadManifestMissingArchive(t *testing.T) {
	if _, err := readManifest(filepath.Join(t.TempDir(), "missing.tar.gz")); err == nil {
		t.Fatal("expected missing archive error")
	}
}

func TestReadEmbeddedManifestRejectsInvalidJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "archive.tar.gz")
	writeManifestArchive(t, path, []byte("{not json"))
	if _, err := readManifest(path); err == nil {
		t.Fatal("expected invalid embedded JSON to fail")
	}
}

func TestManifestUsesOnlyCanonicalSHA256Field(t *testing.T) {
	manifest := Manifest{Type: "full", SnapshotAt: "2026-01-01T00:00:00Z", SHA256: manifestChecksum(nil)}
	raw, err := encodeManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "checksum") {
		t.Fatalf("manifest serialized a noncanonical checksum field: %s", raw)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, ok := decoded["sha256"]; !ok {
		t.Fatalf("canonical sha256 field is absent: %s", raw)
	}
}

func TestManifestEncryptionMethodOmittedWhenUnencrypted(t *testing.T) {
	manifest := Manifest{Type: "full", SnapshotAt: "2026-01-01T00:00:00Z", SHA256: manifestChecksum(nil)}
	raw, err := encodeManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"encryption_method"`) {
		t.Fatalf("expected encryption_method omitted for unencrypted backup: %s", raw)
	}
}
