package securitydata

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

	"github.com/webappsgo/caslink/src/common/httpretry"
)

func TestNVDFeedFullLoadCachesVerifiedFeedsAndSkipsUnchangedModifiedFeed(t *testing.T) {
	now := time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC)
	feeds := map[string][]byte{
		"2026":     []byte(`{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","published":"2026-10-01T04:00:00.000","lastModified":"2026-10-02T04:00:00.000","sourceIdentifier":"test"}}]}`),
		"modified": []byte(`{"totalResults":0,"vulnerabilities":[]}`),
	}
	requests := map[string]int{}
	server := nvdFeedServer(t, feeds, requests)
	defer server.Close()
	dataDir := t.TempDir()
	manager := New(Config{DataDir: dataDir, NVD: NVDConfig{Source: server.URL}})
	manager.now = func() time.Time { return now }
	if err := manager.Update(context.Background()); err != nil {
		t.Fatalf("first feed update: %v", err)
	}
	cveDir := filepath.Join(dataDir, "security", "cve")
	records, byID, err := readCVEFile(filepath.Join(cveDir, "nvd.json"))
	if err != nil || len(records) != 1 || byID["CVE-2026-0001"] == nil {
		t.Fatalf("stored CVE records = %d, err=%v", len(records), err)
	}
	if got := requests["GET /nvdcve-2.0-2026.json.gz"]; got != 1 {
		t.Fatalf("2026 feed downloads = %d, want 1", got)
	}
	if got := requests["GET /nvdcve-2.0-modified.json.gz"]; got != 1 {
		t.Fatalf("modified feed downloads = %d, want 1", got)
	}
	for year := 2002; year <= now.Year(); year++ {
		path := filepath.Join(cveDir, "feeds", "nvdcve-2.0-"+strconv.Itoa(year)+".json.gz")
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("verified year feed %d was not cached: %v", year, err)
		}
	}
	if err := manager.Update(context.Background()); err != nil {
		t.Fatalf("unchanged daily update: %v", err)
	}
	if got := requests["GET /nvdcve-2.0-modified.json.gz"]; got != 1 {
		t.Fatalf("unchanged modified feed downloads = %d, want 1", got)
	}
	if got := manager.HealthChecks()["cve_nvd"]; got != "ok" {
		t.Fatalf("cve_nvd health = %q", got)
	}
}

func TestNVDFeedFirstRunReplacesUnverifiedDataset(t *testing.T) {
	now := time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC)
	dataDir := t.TempDir()
	cveDir := filepath.Join(dataDir, "security", "cve")
	if err := os.MkdirAll(cveDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacy := []byte(`[{"id":"CVE-1999-0001","published":"1999-01-01T00:00:00Z","lastModified":"1999-01-01T00:00:00Z"}]`)
	if err := os.WriteFile(filepath.Join(cveDir, "nvd.json"), legacy, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cveDir, ".last_updated"), []byte(now.Format(time.RFC3339)), 0600); err != nil {
		t.Fatal(err)
	}
	requests := map[string]int{}
	server := nvdFeedServer(t, nil, requests)
	defer server.Close()
	manager := New(Config{DataDir: dataDir, NVD: NVDConfig{Source: server.URL}})
	manager.now = func() time.Time { return now }
	if err := manager.Update(context.Background()); err != nil {
		t.Fatalf("feed refresh: %v", err)
	}
	records, _, err := readCVEFile(filepath.Join(cveDir, "nvd.json"))
	if err != nil || len(records) != 0 {
		t.Fatalf("rebuilt dataset retained unverified legacy CVEs: records=%d err=%v", len(records), err)
	}
	if got := requests["GET /nvdcve-2.0-2002.json.gz"]; got != 1 {
		t.Fatalf("first feed refresh downloaded 2002 feed %d times, want 1", got)
	}
}

func TestNVDModifiedFeedReplacesAndAddsRecords(t *testing.T) {
	now := time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC)
	oldYear := []byte(`{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","published":"2026-10-01T04:00:00.000","lastModified":"2026-10-02T04:00:00.000","description":"old"}}]}`)
	oldModified := []byte(`{"totalResults":0,"vulnerabilities":[]}`)
	newModified := []byte(`{"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","published":"2026-10-01T04:00:00.000","lastModified":"2026-12-01T06:00:00Z","description":"updated"}},{"cve":{"id":"CVE-2026-0002","published":"2026-10-01T04:00:00.000","lastModified":"2026-12-01T06:00:00Z","description":"new"}}]}`)
	modified := oldModified
	feeds := map[string][]byte{"2026": oldYear, "modified": oldModified}
	requests := map[string]int{}
	server := nvdFeedServerDynamic(t, requests, func(name string) []byte {
		if name == "modified" {
			return modified
		}
		if body := feeds[name]; body != nil {
			return body
		}
		return []byte(`{"totalResults":0,"vulnerabilities":[]}`)
	})
	defer server.Close()
	manager := New(Config{DataDir: t.TempDir(), NVD: NVDConfig{Source: server.URL}})
	manager.now = func() time.Time { return now }
	if err := manager.Update(context.Background()); err != nil {
		t.Fatalf("initial full update: %v", err)
	}
	modified = newModified
	now = now.Add(time.Hour)
	if err := manager.Update(context.Background()); err != nil {
		t.Fatalf("incremental modified update: %v", err)
	}
	records, byID, err := readCVEFile(filepath.Join(manager.cfg.DataDir, "security", "cve", "nvd.json"))
	if err != nil || len(records) != 2 {
		t.Fatalf("merged records = %d, err=%v", len(records), err)
	}
	var updated map[string]any
	if err := json.Unmarshal(byID["CVE-2026-0001"], &updated); err != nil || updated["description"] != "updated" {
		t.Fatalf("updated CVE record = %#v, err=%v", updated, err)
	}
	if byID["CVE-2026-0002"] == nil {
		t.Fatal("modified feed did not add the new CVE")
	}
	if got := requests["GET /nvdcve-2.0-2026.json.gz"]; got != 1 {
		t.Fatalf("unchanged year feed downloads = %d, want 1", got)
	}
}

func TestNVDInitialLoadResumesFromPreviouslyVerifiedYearFeeds(t *testing.T) {
	requests := map[string]int{}
	failAt2004 := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests[r.Method+" "+r.URL.Path]++
		name := nvdFeedName(r.URL.Path)
		if name == "2004" && strings.HasSuffix(r.URL.Path, ".meta") && failAt2004 {
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		metadata, compressed := makeNVDFeed([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
		if strings.HasSuffix(r.URL.Path, ".meta") {
			_, _ = fmt.Fprint(w, metadata)
			return
		}
		_, _ = w.Write(compressed)
	}))
	defer server.Close()
	dataDir := t.TempDir()
	manager := New(Config{DataDir: dataDir, NVD: NVDConfig{Source: server.URL}})
	manager.now = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	if err := manager.Update(context.Background()); err == nil || !Retryable(err) {
		t.Fatalf("interrupted first load error = %v, want retryable", err)
	}
	for _, year := range []string{"2002", "2003"} {
		if got := requests["GET /nvdcve-2.0-"+year+".json.gz"]; got != 1 {
			t.Fatalf("first attempt %s downloads = %d, want 1", year, got)
		}
	}
	failAt2004 = false
	if err := manager.Update(context.Background()); err != nil {
		t.Fatalf("resumed first load: %v", err)
	}
	for _, year := range []string{"2002", "2003"} {
		if got := requests["GET /nvdcve-2.0-"+year+".json.gz"]; got != 1 {
			t.Fatalf("resumed attempt redownloaded verified %s feed %d times", year, got)
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, "security", "cve", "nvd.json")); err != nil {
		t.Fatalf("resumed first load did not commit complete dataset: %v", err)
	}
}

func TestNVDFeedChecksumFailureLeavesNoDatasetOrStagingFile(t *testing.T) {
	feeds := map[string][]byte{"2002": []byte(`{"totalResults":0,"vulnerabilities":[]}`)}
	requests := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := nvdFeedName(r.URL.Path)
		requests[r.Method+" "+r.URL.Path]++
		if strings.HasSuffix(r.URL.Path, ".meta") {
			metadata, _ := makeNVDFeed(feeds[name])
			lines := strings.Split(metadata, "\n")
			lines[4] = "sha256:" + strings.Repeat("0", sha256.Size*2)
			_, _ = fmt.Fprint(w, strings.Join(lines, "\n"))
			return
		}
		_, compressed := makeNVDFeed(feeds[name])
		_, _ = w.Write(compressed)
	}))
	defer server.Close()
	dataDir := t.TempDir()
	manager := New(Config{DataDir: dataDir, NVD: NVDConfig{Source: server.URL}})
	manager.now = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	if err := manager.Update(context.Background()); err == nil {
		t.Fatal("checksum mismatch unexpectedly succeeded")
	}
	cveDir := filepath.Join(dataDir, "security", "cve")
	if _, err := os.Stat(filepath.Join(cveDir, "nvd.json")); !os.IsNotExist(err) {
		t.Fatalf("failed first load created nvd.json: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(cveDir, "feeds"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("staged feed remained after failure: %s", entry.Name())
		}
	}
}

func TestNVDFeedWithNoValidRecordWarnsOnceAndDoesNotCreateDataset(t *testing.T) {
	invalid := []byte(`{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2002-0001","published":"invalid","lastModified":"invalid"}}]}`)
	requests := map[string]int{}
	server := nvdFeedServer(t, map[string][]byte{"2002": invalid}, requests)
	defer server.Close()
	warnings := make([]string, 0, 1)
	dataDir := t.TempDir()
	manager := New(Config{DataDir: dataDir, NVD: NVDConfig{Source: server.URL}, Warnf: func(format string, args ...any) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	}})
	manager.now = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	if err := manager.Update(context.Background()); err == nil {
		t.Fatal("non-empty feed with no valid records unexpectedly succeeded")
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "skipped 1") || !strings.Contains(warnings[0], "CVE-2002-0001") {
		t.Fatalf("invalid-record warnings = %#v", warnings)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "security", "cve", "nvd.json")); !os.IsNotExist(err) {
		t.Fatalf("invalid NVD feed created a dataset: %v", err)
	}
}

func TestNVDTerminalFeedStatusIsNotRetried(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".meta") {
			attempts++
			http.NotFound(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	manager := New(Config{DataDir: t.TempDir(), NVD: NVDConfig{Source: server.URL}})
	if err := manager.Update(context.Background()); err == nil || Retryable(err) {
		t.Fatalf("404 update error = %v, want terminal", err)
	}
	if attempts != 1 {
		t.Fatalf("terminal metadata requests = %d, want 1", attempts)
	}
}

func TestNVDHealthTracksLatestSourceFailureClass(t *testing.T) {
	manager := New(Config{NVD: NVDConfig{Source: "https://nvd.example.test/feeds"}})
	for _, test := range []struct {
		name string
		err  error
		want string
	}{
		{name: "success clears failure"},
		{name: "transient request", err: retryable(fmt.Errorf("temporary timeout")), want: "degraded"},
		{name: "gone feed", err: fmt.Errorf("fetch: %w", &httpretry.HTTPStatusError{Status: http.StatusGone}), want: "error"},
		{name: "configuration rejection", err: fmt.Errorf("fetch: %w", &httpretry.HTTPStatusError{Status: http.StatusForbidden}), want: "error"},
		{name: "server failure", err: fmt.Errorf("fetch: %w", &httpretry.HTTPStatusError{Status: http.StatusServiceUnavailable}), want: "degraded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager.recordNVDRun(test.err)
			manager.mu.RLock()
			got := manager.nvdRunFailure
			manager.mu.RUnlock()
			if got != test.want {
				t.Fatalf("NVD latest-run health = %q, want %q", got, test.want)
			}
		})
	}
}

func nvdFeedServer(t *testing.T, feeds map[string][]byte, requests map[string]int) *httptest.Server {
	return nvdFeedServerDynamic(t, requests, func(name string) []byte {
		if body, ok := feeds[name]; ok {
			return body
		}
		return []byte(`{"totalResults":0,"vulnerabilities":[]}`)
	})
}

func nvdFeedServerDynamic(t *testing.T, requests map[string]int, bodyFor func(string) []byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests[r.Method+" "+r.URL.Path]++
		name := nvdFeedName(r.URL.Path)
		body := bodyFor(name)
		metadata, compressed := makeNVDFeed(body)
		if strings.HasSuffix(r.URL.Path, ".meta") {
			_, _ = fmt.Fprint(w, metadata)
			return
		}
		if strings.HasSuffix(r.URL.Path, ".json.gz") {
			w.Header().Set("Content-Length", strconv.Itoa(len(compressed)))
			_, _ = w.Write(compressed)
			return
		}
		http.NotFound(w, r)
	}))
}

func nvdFeedName(path string) string {
	base := filepath.Base(path)
	base = strings.TrimPrefix(base, "nvdcve-2.0-")
	base = strings.TrimSuffix(base, ".json.gz")
	return strings.TrimSuffix(base, ".meta")
}

func makeNVDFeed(raw []byte) (string, []byte) {
	digest := sha256.Sum256(raw)
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, _ = writer.Write(raw)
	_ = writer.Close()
	meta := fmt.Sprintf("lastModifiedDate:2026-12-01T00:00:00Z\nsize:%d\nzipSize:%d\ngzSize:%d\nsha256:%s\n", len(raw), compressed.Len(), compressed.Len(), hex.EncodeToString(digest[:]))
	return meta, compressed.Bytes()
}
