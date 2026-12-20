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
	"time"
)

func TestNVDUpdatePersistsRawCVEObjectsAndMarker(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("resultsPerPage") != "2000" || r.URL.Query().Get("startIndex") != "0" {
			t.Errorf("unexpected NVD pagination query: %s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"resultsPerPage":2000,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","published":"2026-10-01T04:00:00.000","lastModified":"2026-10-02T04:00:00.000","sourceIdentifier":"test","descriptions":[]}}]}`))
	}))
	defer server.Close()
	dataDir := t.TempDir()
	manager := New(Config{DataDir: dataDir, NVD: NVDConfig{Source: server.URL}})
	if err := manager.Update(context.Background()); err != nil {
		t.Fatalf("update NVD: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dataDir, "security", "cve", "nvd.json"))
	if err != nil {
		t.Fatal(err)
	}
	var records []map[string]any
	if err := json.Unmarshal(data, &records); err != nil || len(records) != 1 || records[0]["id"] != "CVE-2026-0001" {
		t.Fatalf("stored raw CVE objects = %s err=%v", data, err)
	}
	marker, err := os.ReadFile(filepath.Join(dataDir, "security", "cve", ".last_updated"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := time.Parse(time.RFC3339, string(marker)); err != nil {
		t.Fatalf("invalid freshness marker %q: %v", marker, err)
	}
	if got := manager.HealthChecks()["cve_nvd"]; got != "ok" {
		t.Fatalf("cve_nvd health = %q", got)
	}
}

func TestNVDUpdateSkipsInvalidTimestampsAndWarnsOnce(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"resultsPerPage":2000,"startIndex":0,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","published":"invalid","lastModified":"2026-10-02T04:00:00.000"}},{"cve":{"id":"CVE-2026-0002","published":"2026-10-01T04:00:00.000","lastModified":"2026-10-02T04:00:00Z"}}]}`))
	}))
	defer server.Close()
	warnings := make([]string, 0, 1)
	manager := New(Config{DataDir: t.TempDir(), NVD: NVDConfig{Source: server.URL}, Warnf: func(format string, args ...any) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	}})
	if err := manager.Update(context.Background()); err != nil {
		t.Fatalf("update NVD with one invalid timestamp record: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "skipped 1") || !strings.Contains(warnings[0], "CVE-2026-0001") {
		t.Fatalf("NVD warnings = %#v", warnings)
	}
	records, _, err := readCVEFile(filepath.Join(manager.cfg.DataDir, "security", "cve", "nvd.json"))
	var stored struct {
		ID string `json:"id"`
	}
	if err == nil && len(records) == 1 {
		err = json.Unmarshal(records[0], &stored)
	}
	if err != nil || len(records) != 1 || stored.ID != "CVE-2026-0002" {
		t.Fatalf("stored valid records = %#v, err=%v", records, err)
	}
}

func TestNVDUpdateFailsWhenNonemptyPageHasNoValidRecords(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"resultsPerPage":2000,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","published":"invalid","lastModified":"invalid"}}]}`))
	}))
	defer server.Close()
	warnings := 0
	manager := New(Config{DataDir: t.TempDir(), NVD: NVDConfig{Source: server.URL}, Warnf: func(string, ...any) { warnings++ }})
	if err := manager.Update(context.Background()); err == nil {
		t.Fatal("update succeeded when a nonempty page had no valid records")
	}
	if warnings != 1 {
		t.Fatalf("invalid-record warning count = %d, want one", warnings)
	}
	if _, err := os.Stat(filepath.Join(manager.cfg.DataDir, "security", "cve", "nvd.json")); !os.IsNotExist(err) {
		t.Fatalf("invalid dataset was written: %v", err)
	}
}

func TestNVDUpdateAcceptsAnEmptyDataset(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"resultsPerPage":2000,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`))
	}))
	defer server.Close()
	manager := New(Config{DataDir: t.TempDir(), NVD: NVDConfig{Source: server.URL}})
	if err := manager.Update(context.Background()); err != nil {
		t.Fatalf("update empty NVD dataset: %v", err)
	}
	records, _, err := readCVEFile(filepath.Join(manager.cfg.DataDir, "security", "cve", "nvd.json"))
	if err != nil || len(records) != 0 {
		t.Fatalf("stored empty NVD dataset = %#v, err=%v", records, err)
	}
}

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

func TestNVDFailurePreservesLastGoodDataAndMarker(t *testing.T) {
	dataDir := t.TempDir()
	dir := filepath.Join(dataDir, "security", "cve")
	if err := os.MkdirAll(dir, 0750); err != nil {
		t.Fatal(err)
	}
	original := []byte(`[{"id":"CVE-2025-0001","descriptions":[]}]`)
	marker := []byte("2026-01-01T00:00:00Z")
	if err := os.WriteFile(filepath.Join(dir, "nvd.json"), original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".last_updated"), marker, 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	manager := New(Config{DataDir: dataDir, NVD: NVDConfig{Source: server.URL}})
	if err := manager.Update(context.Background()); err == nil {
		t.Fatal("update succeeded after HTTP 503")
	}
	gotData, err := os.ReadFile(filepath.Join(dir, "nvd.json"))
	if err != nil {
		t.Fatal(err)
	}
	gotMarker, err := os.ReadFile(filepath.Join(dir, ".last_updated"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotData) != string(original) || string(gotMarker) != string(marker) {
		t.Fatalf("failed update changed last-good data or marker: data=%s marker=%s", gotData, gotMarker)
	}
}

func TestNVDMarkerFailureRestoresLastGoodData(t *testing.T) {
	dataDir := t.TempDir()
	dir := filepath.Join(dataDir, "security", "cve")
	if err := os.MkdirAll(dir, 0750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "nvd.json")
	markerPath := filepath.Join(dir, ".last_updated")
	original := []byte(`[{"id":"CVE-2025-0001","descriptions":[]}]`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markerPath, []byte("2026-01-01T00:00:00Z"), 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := os.Remove(markerPath); err != nil {
			t.Errorf("remove NVD freshness marker during fetch: %v", err)
		}
		if err := os.Mkdir(markerPath, 0700); err != nil {
			t.Errorf("replace NVD freshness marker with a directory: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"resultsPerPage":2000,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","published":"2026-10-01T04:00:00.000","lastModified":"2026-10-02T04:00:00.000","sourceIdentifier":"test","descriptions":[]}}]}`))
	}))
	defer server.Close()
	manager := New(Config{DataDir: dataDir, NVD: NVDConfig{Source: server.URL}})
	if err := manager.updateNVD(context.Background()); err == nil {
		t.Fatal("update succeeded after the freshness-marker write failed")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(original) {
		t.Fatalf("last-good NVD data after marker failure = %q, err=%v", got, err)
	}
}

func TestTrivyHealthIsConditionalAndRequiresValidFiles(t *testing.T) {
	dataDir := t.TempDir()
	if checks := New(Config{DataDir: dataDir}).HealthChecks(); len(checks) != 1 {
		t.Fatalf("disabled Trivy checks = %#v", checks)
	}
	manager := New(Config{DataDir: dataDir, Trivy: TrivyConfig{Enabled: true, Source: "ghcr.io/aquasecurity/trivy-db:2"}})
	if got := manager.HealthChecks()["trivy_db"]; got != "error" {
		t.Fatalf("missing Trivy DB health = %q", got)
	}
	dir := filepath.Join(dataDir, "security", "trivy")
	if err := os.MkdirAll(dir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "trivy.db"), []byte("db"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"), []byte(`{"NextUpdate":"2027-01-01T00:00:00Z"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := manager.HealthChecks()["trivy_db"]; got != "degraded" {
		t.Fatalf("missing freshness marker health = %q", got)
	}
}

func TestInvalidNVDResponseDoesNotCreatePartialDataset(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.TrimSpace(`{"totalResults":1,"startIndex":0,"vulnerabilities":[]}`)))
	}))
	defer server.Close()
	dataDir := t.TempDir()
	manager := New(Config{DataDir: dataDir, NVD: NVDConfig{Source: server.URL}})
	if err := manager.Update(context.Background()); err == nil {
		t.Fatal("incomplete pagination response succeeded")
	}
	if _, err := os.Stat(filepath.Join(dataDir, "security", "cve", "nvd.json")); !os.IsNotExist(err) {
		t.Fatalf("partial NVD file exists after failure: err=%v", err)
	}
}

func TestNVDUpdatePaginatesAllResults(t *testing.T) {
	var manager *Manager
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start, err := strconv.Atoi(r.URL.Query().Get("startIndex"))
		if err != nil {
			t.Errorf("invalid startIndex %q: %v", r.URL.Query().Get("startIndex"), err)
		}
		if got := r.URL.Query().Get("resultsPerPage"); got != "2000" {
			t.Errorf("resultsPerPage = %q, want 2000", got)
		}
		count := 2000
		if start == 2000 {
			count = 1
		}
		vulnerabilities := make([]map[string]any, count)
		for i := range vulnerabilities {
			vulnerabilities[i] = map[string]any{"cve": map[string]any{
				"id":        fmt.Sprintf("CVE-2026-%04d", start+i),
				"published": "2026-10-01T04:00:00.000", "lastModified": "2026-10-02T04:00:00.000",
			}}
		}
		response, err := json.Marshal(map[string]any{
			"resultsPerPage":  2000,
			"startIndex":      start,
			"totalResults":    2001,
			"vulnerabilities": vulnerabilities,
		})
		if err != nil {
			t.Errorf("encode NVD response: %v", err)
			return
		}
		_, _ = w.Write(response)
		if start == 0 && manager != nil {
			manager.mu.Lock()
			manager.lastRequest = time.Time{}
			manager.mu.Unlock()
		}
	}))
	defer server.Close()

	manager = New(Config{DataDir: t.TempDir(), NVD: NVDConfig{Source: server.URL}})
	if err := manager.Update(context.Background()); err != nil {
		t.Fatalf("update NVD: %v", err)
	}
	records, _, err := readCVEFile(filepath.Join(manager.cfg.DataDir, "security", "cve", "nvd.json"))
	if err != nil {
		t.Fatalf("read stored NVD records: %v", err)
	}
	if len(records) != 2001 {
		t.Fatalf("stored NVD record count = %d, want 2001", len(records))
	}
}

func TestNVDIncrementalUpdateReplacesMatchingIDsAndKeepsOthers(t *testing.T) {
	dataDir := t.TempDir()
	now := time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC)
	initialTime := now
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 1 {
			if r.URL.Query().Has("lastModStartDate") || r.URL.Query().Has("lastModEndDate") {
				t.Errorf("first update unexpectedly requested an incremental window: %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"resultsPerPage":2000,"startIndex":0,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","published":"2026-10-01T04:00:00.000","lastModified":"2026-10-02T04:00:00.000","description":"old"}},{"cve":{"id":"CVE-2026-0002","published":"2026-10-01T04:00:00.000","lastModified":"2026-10-02T04:00:00.000","description":"keep"}}]}`))
			return
		}
		from, err := time.Parse("2006-01-02T15:04:05.000Z", r.URL.Query().Get("lastModStartDate"))
		if err != nil || !from.Equal(initialTime) {
			t.Errorf("incremental start = %q (%v), want %s", r.URL.Query().Get("lastModStartDate"), err, initialTime.Format("2006-01-02T15:04:05.000Z"))
		}
		if r.URL.Query().Get("lastModEndDate") == "" {
			t.Error("incremental request omitted lastModEndDate")
		}
		_, _ = w.Write([]byte(`{"resultsPerPage":2000,"startIndex":0,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","published":"2026-10-01T04:00:00.000","lastModified":"2026-12-01T06:00:00Z","description":"updated"}},{"cve":{"id":"CVE-2026-0003","published":"2026-10-01T04:00:00.000","lastModified":"2026-12-01T06:00:00Z","description":"new"}}]}`))
	}))
	defer server.Close()

	manager := New(Config{DataDir: dataDir, NVD: NVDConfig{Source: server.URL}})
	manager.now = func() time.Time { return now }
	if err := manager.Update(context.Background()); err != nil {
		t.Fatalf("initial full update: %v", err)
	}
	now = now.Add(time.Hour)
	manager.mu.Lock()
	manager.lastRequest = time.Time{}
	manager.mu.Unlock()
	if err := manager.Update(context.Background()); err != nil {
		t.Fatalf("incremental update: %v", err)
	}
	records, byID, err := readCVEFile(filepath.Join(dataDir, "security", "cve", "nvd.json"))
	if err != nil {
		t.Fatalf("read merged records: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("merged record count = %d, want 3", len(records))
	}
	var updated map[string]string
	if err := json.Unmarshal(byID["CVE-2026-0001"], &updated); err != nil {
		t.Fatalf("decode updated record: %v", err)
	}
	if updated["description"] != "updated" {
		t.Fatalf("updated CVE description = %q, want updated", updated["description"])
	}
	if _, ok := byID["CVE-2026-0002"]; !ok {
		t.Fatal("incremental update removed an unchanged CVE")
	}
	if _, ok := byID["CVE-2026-0003"]; !ok {
		t.Fatal("incremental update did not add a new CVE")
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
