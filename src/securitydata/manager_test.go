package securitydata

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestValidNVDTimestampAcceptsUTCOffsetAndZoneLessUTC(t *testing.T) {
	for _, value := range []string{"1988-10-01T04:00:00.000", "1988-10-01T04:00:00Z", "1988-10-01T06:00:00+02:00"} {
		if !validNVDTimestamp(value) {
			t.Errorf("validNVDTimestamp(%q) = false", value)
		}
	}
	for _, value := range []string{"", "not-a-time"} {
		if validNVDTimestamp(value) {
			t.Errorf("validNVDTimestamp(%q) = true", value)
		}
	}
}

func TestTrivyUpdatePullsAndExtractsOCIArchive(t *testing.T) {
	archive := trivyArchive(t, true)
	server := newTrivyRegistry(t, archive)
	defer server.Close()

	dataDir := t.TempDir()
	manager := New(Config{DataDir: dataDir, Trivy: TrivyConfig{Enabled: true, Source: server.URL + "/aquasecurity/trivy-db:2"}})
	manager.client = server.Client()
	if err := manager.updateTrivy(context.Background()); err != nil {
		t.Fatalf("update Trivy database: %v", err)
	}
	dir := filepath.Join(dataDir, "security", "trivy")
	db, err := os.ReadFile(filepath.Join(dir, "trivy.db"))
	if err != nil || string(db) != "trivy database" {
		t.Fatalf("extracted trivy.db = %q, err=%v", db, err)
	}
	metadata, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
	if err != nil || !json.Valid(metadata) {
		t.Fatalf("extracted metadata.json = %q, err=%v", metadata, err)
	}
	if got := manager.HealthChecks()["trivy_db"]; got != "ok" {
		t.Fatalf("trivy_db health = %q, want ok", got)
	}
}

func TestTrivyRetriesTruncatedAuthenticatedBlob(t *testing.T) {
	archive := trivyArchive(t, true)
	blobHits := 0
	var registry *httptest.Server
	registry = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = w.Write([]byte(`{"token":"registry-token"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer registry-token" {
			w.Header().Set("Www-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="registry",scope="repository:aquasecurity/trivy-db:pull"`, registry.URL))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/aquasecurity/trivy-db/manifests/2":
			_, _ = w.Write([]byte(`{"schemaVersion":2,"layers":[{"mediaType":"application/vnd.aquasec.trivy.db.layer.v1.tar+gzip","digest":"sha256:abc"}]}`))
		case "/v2/aquasecurity/trivy-db/blobs/sha256:abc":
			blobHits++
			if blobHits == 1 {
				w.Header().Set("Content-Length", strconv.Itoa(len(archive)+1))
			}
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer registry.Close()

	manager := New(Config{DataDir: t.TempDir(), Trivy: TrivyConfig{Enabled: true, Source: registry.URL + "/aquasecurity/trivy-db:2"}})
	manager.client = registry.Client()
	if err := manager.updateTrivy(context.Background()); err != nil {
		t.Fatalf("updateTrivy() error = %v", err)
	}
	if blobHits != 2 {
		t.Fatalf("blob request attempts = %d, want 2", blobHits)
	}
}

func TestTrivyInvalidArchivePreservesLastGoodDirectory(t *testing.T) {
	server := newTrivyRegistry(t, trivyArchive(t, false))
	defer server.Close()

	dataDir := t.TempDir()
	dir := filepath.Join(dataDir, "security", "trivy")
	if err := os.MkdirAll(dir, 0750); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"trivy.db": "last good", "metadata.json": `{"NextUpdate":"2026-12-01T00:00:00Z"}`, ".last_updated": "2026-12-01T00:00:00Z"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}

	manager := New(Config{DataDir: dataDir, Trivy: TrivyConfig{Enabled: true, Source: server.URL + "/aquasecurity/trivy-db:2"}})
	manager.client = server.Client()
	if err := manager.updateTrivy(context.Background()); err == nil {
		t.Fatal("update succeeded with an archive missing trivy.db")
	}
	got, err := os.ReadFile(filepath.Join(dir, "trivy.db"))
	if err != nil || string(got) != "last good" {
		t.Fatalf("last-good Trivy DB = %q, err=%v", got, err)
	}
	marker, err := os.ReadFile(filepath.Join(dir, ".last_updated"))
	if err != nil || string(marker) != "2026-12-01T00:00:00Z" {
		t.Fatalf("last-good Trivy marker = %q, err=%v", marker, err)
	}
}

func trivyArchive(t *testing.T, includeDatabase bool) []byte {
	t.Helper()
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tarWriter := tar.NewWriter(gz)
	files := map[string][]byte{
		"metadata.json": []byte(`{"NextUpdate":"2027-01-01T00:00:00Z"}`),
	}
	if includeDatabase {
		files["trivy.db"] = []byte("trivy database")
	}
	for name, content := range files {
		if err := tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatalf("write Trivy archive header: %v", err)
		}
		if _, err := tarWriter.Write(content); err != nil {
			t.Fatalf("write Trivy archive file: %v", err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatalf("close Trivy archive: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close Trivy gzip: %v", err)
	}
	return archive.Bytes()
}

func newTrivyRegistry(t *testing.T, archive []byte) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = w.Write([]byte(`{"token":"registry-token"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer registry-token" {
			w.Header().Set("Www-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="registry",scope="repository:aquasecurity/trivy-db:pull"`, server.URL))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/aquasecurity/trivy-db/manifests/2":
			if !strings.Contains(r.Header.Get("Accept"), "application/vnd.oci.image.manifest.v1+json") {
				t.Errorf("manifest Accept header = %q", r.Header.Get("Accept"))
			}
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write([]byte(`{"schemaVersion":2,"layers":[{"mediaType":"application/vnd.aquasec.trivy.db.layer.v1.tar+gzip","digest":"sha256:abc"}]}`))
		case "/v2/aquasecurity/trivy-db/blobs/sha256:abc":
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	return server
}
