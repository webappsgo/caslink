package service

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

type blocklistRoundTripper func(*http.Request) (*http.Response, error)

func (fn blocklistRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestBlocklistManagerDetectsMissingInitialData(t *testing.T) {
	manager, err := NewBlocklistManager(t.TempDir(), config.BlocklistsConfig{})
	if err != nil {
		t.Fatalf("create blocklist manager: %v", err)
	}
	if !manager.NeedsInitialDownload() {
		t.Fatal("empty built-in blocklist did not require an initial download")
	}
	manager.mu.Lock()
	manager.data[blocklistBuiltinID] = blocklistSnapshot{IPs: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	manager.mu.Unlock()
	if manager.NeedsInitialDownload() {
		t.Fatal("available built-in blocklist data still required an initial download")
	}
}

func TestBlocklistUpdateCallbackRunsAfterSuccessfulUpdate(t *testing.T) {
	source := enabledBlocklistSource()
	source.URL = "https://example.com/list"
	manager, err := NewBlocklistManager(t.TempDir(), config.BlocklistsConfig{Enabled: true, ExtraSources: []config.BlocklistExtraSource{source}})
	if err != nil {
		t.Fatalf("create blocklist manager: %v", err)
	}
	manager.client = &http.Client{Transport: blocklistRoundTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("8.8.8.8\n")),
		}, nil
	})}
	callbackCalls := 0
	manager.SetUpdateCallback(func() { callbackCalls++ })
	result := manager.Update(context.Background(), source.ID, true)
	if result.Status != "ok" || result.RuleCount != 1 {
		t.Fatalf("blocklist update result = %+v, want one loaded rule", result)
	}
	if callbackCalls != 1 {
		t.Fatalf("update callback calls = %d, want 1", callbackCalls)
	}
}

func TestReadBlocklistPayloadEnforcesTransferredAndDecodedLimits(t *testing.T) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write([]byte("123456789")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	decoded, err := readBlocklistPayload("feed.gz", "", bytes.NewReader(compressed.Bytes()), int64(compressed.Len()), 9)
	if err != nil || string(decoded) != "123456789" {
		t.Fatalf("readBlocklistPayload() = %q, %v", decoded, err)
	}
	if _, err := readBlocklistPayload("feed.gz", "", bytes.NewReader(compressed.Bytes()), int64(compressed.Len()-1), 9); err != errBlocklistTooLarge {
		t.Fatalf("transferred limit error = %v, want %v", err, errBlocklistTooLarge)
	}
	if _, err := readBlocklistPayload("feed.gz", "", bytes.NewReader(compressed.Bytes()), int64(compressed.Len()), 8); err != errBlocklistTooLarge {
		t.Fatalf("decoded limit error = %v, want %v", err, errBlocklistTooLarge)
	}
	if _, err := readBlocklistPayload("feed.gz", "", bytes.NewReader([]byte("not gzip")), 64, 64); err != errBlocklistInvalidCompression {
		t.Fatalf("invalid compression error = %v, want %v", err, errBlocklistInvalidCompression)
	}
}

func TestParseBlocklistIPAndDropUnsafeRanges(t *testing.T) {
	snapshot, skipped, err := parseBlocklist([]byte("# comment\n203.0.113.0/24\n8.8.8.8 ; public\n10.0.0.0/8\ninvalid\n"), "ip")
	if err != nil {
		t.Fatalf("parseBlocklist() error = %v", err)
	}
	if len(snapshot.IPs) != 1 || snapshot.IPs[0].String() != "8.8.8.8/32" {
		t.Fatalf("parsed IP ranges = %v", snapshot.IPs)
	}
	if skipped != 3 {
		t.Fatalf("skipped = %d, want 3", skipped)
	}
}

func TestParseBlocklistHonorsCIDRAndHostsFormats(t *testing.T) {
	cidr, _, err := parseBlocklistFormat([]byte("8.8.8.0/24\n"), "ip", "cidr")
	if err != nil || len(cidr.IPs) != 1 || cidr.IPs[0].String() != "8.8.8.0/24" {
		t.Fatalf("CIDR parse = %+v, %v", cidr, err)
	}
	if _, _, err := parseBlocklistFormat([]byte("8.8.8.8\n"), "ip", "cidr"); err == nil {
		t.Fatal("CIDR format accepted an address without a prefix length")
	}
	hosts, _, err := parseBlocklistFormat([]byte("8.8.8.8 dns.example alias.example\n"), "ip", "hosts")
	if err != nil || len(hosts.IPs) != 1 || hosts.IPs[0].String() != "8.8.8.8/32" {
		t.Fatalf("hosts parse = %+v, %v", hosts, err)
	}
}

func TestNormalizeBlocklistDomain(t *testing.T) {
	got, err := normalizeBlocklistDomain("*.BÜCHER.example.")
	if err != nil {
		t.Fatalf("normalizeBlocklistDomain() error = %v", err)
	}
	if got != "*.xn--bcher-kva.example" {
		t.Fatalf("normalized domain = %q", got)
	}
	if _, err := normalizeBlocklistDomain("*.co.uk"); err == nil {
		t.Fatal("public-suffix wildcard was accepted")
	}
}

func TestBlocklistSnapshotMatchesNetwork(t *testing.T) {
	manager := &BlocklistManager{policy: structBlocklistPolicy(), entries: map[string]blocklistEntry{"test": {BlocklistExtraSource: enabledBlocklistSource()}}, data: map[string]blocklistSnapshot{"test": {IPs: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}}}
	blocked, lists, matched := manager.CheckIP(netip.MustParseAddr("198.51.100.7"))
	if !blocked || len(lists) != 1 || lists[0] != "test" || matched != "198.51.100.0/24" {
		t.Fatalf("CheckIP() = %v, %v, %q", blocked, lists, matched)
	}
}

func TestBlocklistBlockedLast24HoursCounter(t *testing.T) {
	manager := &BlocklistManager{blocked: make([]blocklistCounterBucket, int(blocklistCounterWindow/time.Second))}
	if got := manager.BlockedToday(); got != 0 {
		t.Fatalf("initial BlockedToday() = %d, want 0", got)
	}
	now := time.Now().UTC().Unix()
	old := now - int64(blocklistCounterWindow/time.Second) - 1
	manager.blocked[old%int64(len(manager.blocked))] = blocklistCounterBucket{second: old, count: 9}
	if got := manager.BlockedToday(); got != 0 {
		t.Fatalf("BlockedToday() included an event older than 24 hours: %d", got)
	}
	recent := now - 1
	manager.blocked[recent%int64(len(manager.blocked))] = blocklistCounterBucket{second: recent, count: 2}
	if got := manager.BlockedToday(); got != 2 {
		t.Fatalf("BlockedToday() = %d after a recent event, want 2", got)
	}
	manager.RecordBlocked()
	if got := manager.BlockedToday(); got != 3 {
		t.Fatalf("BlockedToday() = %d after recording one event, want 3", got)
	}
}

func TestBlocklistSourceStatsJSONUsesCanonicalID(t *testing.T) {
	raw, err := json.Marshal(BlocklistSourceStats{ID: "feed", Name: "feed", Type: "ip"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"id":"feed"`) || strings.Contains(string(raw), `"name"`) {
		t.Fatalf("source stats JSON does not use the canonical id field: %s", raw)
	}
	if strings.Contains(string(raw), `"last_updated"`) {
		t.Fatalf("unset source freshness should omit last_updated: %s", raw)
	}
}

func TestBlocklistHealthChecksDegradeWhenNoCopyIsLoaded(t *testing.T) {
	manager, err := NewBlocklistManager(blocklistTestDataDir(t), config.BlocklistsConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := manager.HealthChecks()["blocklist_firehol_level1"]; got != "degraded" {
		t.Fatalf("built-in health status = %q, want degraded", got)
	}
}

func TestDisabledBlocklistsAreOmittedFromHealth(t *testing.T) {
	source := enabledBlocklistSource()
	manager, err := NewBlocklistManager(blocklistTestDataDir(t), config.BlocklistsConfig{
		Enabled: false, ExtraSources: []config.BlocklistExtraSource{source},
	})
	if err != nil {
		t.Fatal(err)
	}
	if checks := manager.HealthChecks(); len(checks) != 0 {
		t.Fatalf("disabled blocklist health checks = %v, want none", checks)
	}
	if order := manager.HealthCheckOrder(); len(order) != 0 {
		t.Fatalf("disabled blocklist health check order = %v, want none", order)
	}
}

func blocklistTestDataDir(t *testing.T) string {
	t.Helper()
	buildInfo, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("cannot determine module path for the project-scoped test directory")
	}
	parts := strings.Split(buildInfo.Main.Path, "/")
	if len(parts) < 2 {
		t.Fatalf("unexpected module path %q", buildInfo.Main.Path)
	}
	parent := filepath.Join(os.TempDir(), parts[len(parts)-2])
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(parent, "caslink-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestRemovedBlocklistRemainsActiveInCurrentProcess(t *testing.T) {
	source := enabledBlocklistSource()
	manager := &BlocklistManager{
		policy:  config.BlocklistsConfig{Enabled: true, ExtraSources: []config.BlocklistExtraSource{source}},
		entries: map[string]blocklistEntry{source.ID: {BlocklistExtraSource: source}},
		retired: map[string]blocklistEntry{},
		data:    map[string]blocklistSnapshot{source.ID: {IPs: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}},
	}
	manager.SetPolicy(config.BlocklistsConfig{Enabled: true})
	if blocked, _, _ := manager.CheckIP(netip.MustParseAddr("198.51.100.12")); !blocked {
		t.Fatal("removed source cache stopped enforcing before cache expiry")
	}
}

func TestRemovedBlocklistRemainsActiveAfterRestart(t *testing.T) {
	dataDir := blocklistTestDataDir(t)
	cacheDir := filepath.Join(dataDir, "security", "blocklists")
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		t.Fatal(err)
	}
	source := enabledBlocklistSource()
	if err := os.WriteFile(filepath.Join(cacheDir, source.ID+".txt"), []byte("8.8.8.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, source.ID+".last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := NewBlocklistManager(dataDir, config.BlocklistsConfig{Enabled: true, ExtraSources: []config.BlocklistExtraSource{source}})
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := os.ReadFile(filepath.Join(cacheDir, source.ID+".source.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(metadata), source.URL) || strings.Contains(string(metadata), `"url"`) {
		t.Fatalf("cache metadata must not duplicate the feed URL: %s", metadata)
	}
	manager.SetPolicy(config.BlocklistsConfig{Enabled: true})
	restarted, err := NewBlocklistManager(dataDir, config.BlocklistsConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if blocked, sources, _ := restarted.CheckIP(netip.MustParseAddr("8.8.8.12")); !blocked || len(sources) != 1 || sources[0] != source.ID {
		t.Fatalf("removed source cache after restart = %t, %v; want active %q source", blocked, sources, source.ID)
	}
}

func structBlocklistPolicy() config.BlocklistsConfig { return config.BlocklistsConfig{Enabled: true} }
func enabledBlocklistSource() config.BlocklistExtraSource {
	enabled := true
	return config.BlocklistExtraSource{ID: "test", Type: "ip", URL: "https://example.com/list", Format: "auto", Enabled: &enabled}
}
