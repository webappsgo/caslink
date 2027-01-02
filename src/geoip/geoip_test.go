package geoip

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

// TestNew_DefaultDirUsesDataDir verifies that the fixed path is under dataDir
// {dataDir}/security/geoip and that the directory is created on disk.
func TestNew_DefaultDirUsesDataDir(t *testing.T) {
	dataDir := t.TempDir()
	svc, err := New(config.GeoIPConfig{}, dataDir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() {
		if err := svc.Close(); err != nil {
			t.Errorf("close GeoIP service: %v", err)
		}
	}()

	want := filepath.Join(dataDir, "security", "geoip")
	if svc.Dir() != want {
		t.Errorf("Dir() = %q, want %q", svc.Dir(), want)
	}
	if fi, err := os.Stat(want); err != nil || !fi.IsDir() {
		t.Errorf("expected directory %q to exist", want)
	}
}

func TestNeedsInitialDownloadChecksSelectedDatabaseFiles(t *testing.T) {
	svc := &Service{dir: t.TempDir()}
	if !svc.NeedsInitialDownload() {
		t.Fatal("missing GeoIP databases did not require an initial download")
	}
	for _, id := range svc.selected() {
		source := sourceByID(id)
		if source == nil {
			t.Fatalf("selected source %q is not registered", id)
		}
		if err := os.WriteFile(filepath.Join(svc.dir, source.file), []byte("database"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if svc.NeedsInitialDownload() {
		t.Fatal("present GeoIP database files still required an initial download")
	}
}

// TestNew_UsesFixedDir verifies that GeoIP configuration cannot redirect the databases.
func TestNew_UsesFixedDir(t *testing.T) {
	dataDir := t.TempDir()
	svc, err := New(config.GeoIPConfig{}, dataDir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() {
		if err := svc.Close(); err != nil {
			t.Errorf("close GeoIP service: %v", err)
		}
	}()

	want := filepath.Join(dataDir, "security", "geoip")
	if svc.Dir() != want {
		t.Errorf("Dir() = %q, want %q", svc.Dir(), want)
	}
	if _, err := os.Stat(want); err != nil {
		t.Errorf("expected fixed dir to be created: %v", err)
	}
}

// TestEnabled verifies the service is always active when initialized.
func TestEnabled(t *testing.T) {
	var nilSvc *Service
	if nilSvc.Enabled() {
		t.Error("nil Service should report Enabled() == false")
	}

	dataDir := t.TempDir()
	disabled, err := New(config.GeoIPConfig{}, dataDir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() {
		if err := disabled.Close(); err != nil {
			t.Errorf("close disabled GeoIP service: %v", err)
		}
	}()
	if !disabled.Enabled() {
		t.Error("an initialized service must always be enabled")
	}

	enabled, err := New(config.GeoIPConfig{}, dataDir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() {
		if err := enabled.Close(); err != nil {
			t.Errorf("close enabled GeoIP service: %v", err)
		}
	}()
	if !enabled.Enabled() {
		t.Error("Enabled() should be true when cfg.Enabled is true")
	}
}

// TestSelected verifies all four source databases are always updated.
func TestSelected(t *testing.T) {
	s := &Service{}
	got := s.selected()
	want := []string{"asn", "country", "city_ipv4", "city_ipv6"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("selected() = %v, want %v", got, want)
	}

	// A nil *Service must return a nil slice, never panic.
	var nilSvc *Service
	if got := nilSvc.selected(); got != nil {
		t.Errorf("nil Service.selected() = %v, want nil", got)
	}
}

// TestCountryAllowed_NilSafe covers the fail-open nil guard.
func TestCountryAllowed_NilAndDisabled(t *testing.T) {
	var nilSvc *Service
	if !nilSvc.CountryAllowed(net.ParseIP("8.8.8.8")) {
		t.Error("nil Service must allow all traffic")
	}

}

// TestCountryAllowed_PrivateIPsBypass verifies loopback/private/link-local
// addresses are never country-blocked, per PART 20 ("never block private/
// internal IPs"), even when the address is nil or the deny list would
// otherwise reject everything.
func TestCountryAllowed_PrivateIPsBypass(t *testing.T) {
	s := &Service{cfg: config.GeoIPConfig{DenyCountries: []string{"US"}}}

	tests := []struct {
		name string
		ip   net.IP
	}{
		{"nil IP", nil},
		{"loopback v4", net.ParseIP("127.0.0.1")},
		{"loopback v6", net.ParseIP("::1")},
		{"private v4 (RFC1918)", net.ParseIP("10.0.0.5")},
		{"private v4 (172.16/12)", net.ParseIP("172.20.1.1")},
		{"private v4 (192.168/16)", net.ParseIP("192.168.1.1")},
		{"link-local", net.ParseIP("169.254.1.1")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !s.CountryAllowed(tt.ip) {
				t.Errorf("expected %v to bypass country blocking", tt.ip)
			}
		})
	}
}

// TestCountryAllowed_UnknownCountryAllows verifies that when no country
// database is loaded (LookupCountry returns ""), the request is allowed —
// graceful degradation per spec rather than fail-closed.
func TestCountryAllowed_UnknownCountryAllows(t *testing.T) {
	s := &Service{cfg: config.GeoIPConfig{DenyCountries: []string{"US"}}}
	// A public, non-private IP with no countryDB loaded.
	if !s.CountryAllowed(net.ParseIP("8.8.8.8")) {
		t.Error("expected unknown country (no DB loaded) to be allowed")
	}
}

// TestLookupCountry_NilSafe verifies LookupCountry never panics on the
// documented nil-guard cases and returns "" when no database is loaded.
func TestLookupCountry_NilSafe(t *testing.T) {
	var nilSvc *Service
	if got := nilSvc.LookupCountry(net.ParseIP("8.8.8.8")); got != "" {
		t.Errorf("nil Service.LookupCountry() = %q, want \"\"", got)
	}

	s := &Service{}
	if got := s.LookupCountry(nil); got != "" {
		t.Errorf("LookupCountry(nil) = %q, want \"\"", got)
	}
	if got := s.LookupCountry(net.ParseIP("8.8.8.8")); got != "" {
		t.Errorf("LookupCountry with no DB loaded = %q, want \"\"", got)
	}
}

// TestLookupCity_NilSafe mirrors TestLookupCountry_NilSafe for LookupCity,
// and checks the country-only fallback path when cityDB is absent but no
// countryDB is loaded either (both nil -> empty result).
func TestLookupCity_NilSafe(t *testing.T) {
	var nilSvc *Service
	if got := nilSvc.LookupCity(net.ParseIP("8.8.8.8")); got != (CityResult{}) {
		t.Errorf("nil Service.LookupCity() = %+v, want zero value", got)
	}

	s := &Service{}
	if got := s.LookupCity(nil); got != (CityResult{}) {
		t.Errorf("LookupCity(nil) = %+v, want zero value", got)
	}
	if got := s.LookupCity(net.ParseIP("8.8.8.8")); got != (CityResult{}) {
		t.Errorf("LookupCity with no DBs loaded = %+v, want zero value", got)
	}
}

// TestClose_NilSafeAndIdempotent verifies Close is safe on a nil Service and
// safe to call twice on the same Service without panicking.
func TestClose_NilSafeAndIdempotent(t *testing.T) {
	var nilSvc *Service
	if err := nilSvc.Close(); err != nil {
		t.Errorf("nil Service.Close() = %v, want nil", err)
	}

	s := &Service{}
	if err := s.Close(); err != nil {
		t.Errorf("Close() = %v, want nil", err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("second Close() = %v, want nil", err)
	}
}

// TestUpdate_DisabledIsNoop verifies Update short-circuits (no HTTP calls,
// no error) when the service is disabled.
func TestUpdateSourcesAreCanonical(t *testing.T) {
	wantFiles := []string{"origin-asn.mmdb", "user-country.mmdb", "dbip-city-ipv4.mmdb", "dbip-city-ipv6.mmdb"}
	if len(sources) != len(wantFiles) {
		t.Fatalf("database source count = %d, want %d", len(sources), len(wantFiles))
	}
	for index, source := range sources {
		if source.file != wantFiles[index] {
			t.Errorf("source %d file = %q, want %q", index, source.file, wantFiles[index])
		}
		if !strings.HasPrefix(source.url, "https://github.com/sapics/ip-location-db/releases/download/latest/") {
			t.Errorf("source %q uses noncanonical URL %q", source.id, source.url)
		}
	}
}

// TestDownloadOne_InvalidMMDBPreservesLiveFile verifies corrupt upstream data
// cannot replace the last usable database.
func TestDownloadOne_InvalidMMDBPreservesLiveFile(t *testing.T) {
	const body = "not-an-mmdb"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	dir := t.TempDir()
	s := &Service{dir: dir}
	source := databaseSource{id: "country", file: "user-country.mmdb", databaseType: "Country (compat=GeoLite2-Country)", url: srv.URL, knownIP: net.ParseIP("8.8.8.8")}
	dst := filepath.Join(dir, source.file)
	if err := os.WriteFile(dst, []byte("previous-live-file"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := s.downloadOne(context.Background(), source); err == nil {
		t.Fatal("downloadOne accepted an invalid MMDB")
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read downloaded file: %v", err)
	}
	if string(got) != "previous-live-file" {
		t.Errorf("live database was replaced with %q", got)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), "-") && strings.HasPrefix(e.Name(), ".") {
			t.Errorf("leftover temp file not cleaned up: %s", e.Name())
		}
	}
}

// TestDownloadOne_NonOKStatusErrors verifies a non-200 response is treated
// as an error and no file is written.
func TestDownloadOne_NonOKStatusErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	dir := t.TempDir()
	s := &Service{dir: dir}
	err := s.downloadOne(context.Background(), databaseSource{id: "country", file: "user-country.mmdb", url: srv.URL})
	if err == nil {
		t.Fatal("expected error for HTTP 404 response, got nil")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "user-country.mmdb")); statErr == nil {
		t.Error("expected no file to be written on non-200 response")
	}
}

// TestDownloadOne_ContextTimeout verifies a slow server past the deadline
// surfaces as an error rather than hanging or silently succeeding.
func TestDownloadOne_ContextTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = w.Write([]byte("too-slow"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	s := &Service{dir: dir}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()

	if err := s.downloadOne(ctx, databaseSource{id: "country", file: "user-country.mmdb", url: srv.URL}); err == nil {
		t.Fatal("expected error when context deadline is exceeded, got nil")
	}
}

// TestDownloadOne_InvalidURLErrors verifies a malformed URL fails at request
// construction rather than panicking.
func TestDownloadOne_InvalidURLErrors(t *testing.T) {
	s := &Service{dir: t.TempDir()}
	err := s.downloadOne(context.Background(), databaseSource{id: "country", file: "user-country.mmdb", url: "://not-a-valid-url"})
	if err == nil {
		t.Fatal("expected error for malformed URL, got nil")
	}
}

// TestLastUpdate_NoFilesReturnsZero verifies the graceful "never updated"
// case returns the zero time rather than an error.
func TestLastUpdate_NoFilesReturnsZero(t *testing.T) {
	s := &Service{dir: t.TempDir()}
	if got := s.LastUpdate(); !got.IsZero() {
		t.Errorf("LastUpdate() = %v, want zero time", got)
	}

	var nilSvc *Service
	if got := nilSvc.LastUpdate(); !got.IsZero() {
		t.Errorf("nil Service.LastUpdate() = %v, want zero time", got)
	}
}

// TestLastUpdate_ReturnsNewestModTime verifies freshness markers are used.
func TestLastUpdate_ReturnsNewestModTime(t *testing.T) {
	dir := t.TempDir()
	s := &Service{dir: dir}

	older := time.Now().Add(-time.Hour)
	newer := time.Now()

	countryPath := filepath.Join(dir, "country.last_updated")
	cityPath := filepath.Join(dir, "city_ipv4.last_updated")
	if err := os.WriteFile(countryPath, []byte("x"), 0o640); err != nil {
		t.Fatalf("write country marker: %v", err)
	}
	if err := os.WriteFile(cityPath, []byte("x"), 0o640); err != nil {
		t.Fatalf("write city marker: %v", err)
	}
	if err := os.Chtimes(countryPath, older, older); err != nil {
		t.Fatalf("chtimes country: %v", err)
	}
	if err := os.Chtimes(cityPath, newer, newer); err != nil {
		t.Fatalf("chtimes city: %v", err)
	}

	got := s.LastUpdate()
	// Allow a small tolerance since filesystem mtime resolution varies.
	if got.Before(newer.Add(-time.Second)) {
		t.Errorf("LastUpdate() = %v, want approximately %v (newest file)", got, newer)
	}
}

// TestOpenReader_MissingFileReturnsNilNil verifies the "best effort" contract
// documented on openReader: an absent file is not an error.
func TestOpenReader_MissingFileReturnsNilNil(t *testing.T) {
	dir := t.TempDir()
	r, err := openReader(filepath.Join(dir, "does-not-exist.mmdb"))
	if err != nil {
		t.Errorf("openReader on missing file: err = %v, want nil", err)
	}
	if r != nil {
		t.Errorf("openReader on missing file: reader = %v, want nil", r)
	}
}

// TestOpenReader_InvalidFileErrors verifies a present-but-corrupt file
// surfaces an error rather than a nil reader (which would be silently
// mistaken for "absent").
func TestOpenReader_InvalidFileErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "corrupt.mmdb")
	if err := os.WriteFile(path, []byte("not a real mmdb file"), 0o640); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	r, err := openReader(path)
	if err == nil {
		t.Error("expected error opening a corrupt MMDB file, got nil")
	}
	if r != nil {
		t.Error("expected nil reader on error")
	}
}

func TestHealthChecksDegradeMissingDatabasesAndRefreshMarkers(t *testing.T) {
	now := time.Now().UTC()
	service := &Service{dir: t.TempDir()}
	checks := service.HealthChecks(now)
	if len(checks) != 4 {
		t.Fatalf("health check count = %d, want 4", len(checks))
	}
	for name, status := range checks {
		if status != "degraded" {
			t.Errorf("%s = %q, want degraded without its database", name, status)
		}
	}
	if !service.NeedsUpdate(now) {
		t.Fatal("first-run databases should require a refresh")
	}
	for _, source := range sources {
		if err := writeMarker(filepath.Join(service.dir, source.id+".last_updated"), now); err != nil {
			t.Fatal(err)
		}
	}
	if service.DatabaseStale("country", now) {
		t.Fatal("fresh source marker reported stale")
	}
	if service.DatabaseStale("unknown", now) == false {
		t.Fatal("unknown database identifier must be stale")
	}
}

func TestPolicyDefaultsFailOpenAndConfigIsCopied(t *testing.T) {
	service := &Service{}
	service.SetConfig(config.GeoIPConfig{DenyCountries: []string{"US"}, UnknownBehavior: "block", TorBehavior: "block"})
	if !service.CountryAllowed(net.ParseIP("8.8.8.8")) {
		t.Fatal("missing country database must fail open even when unknown locations are blocked")
	}
	if service.TorAllowed() {
		t.Fatal("configured Tor blocking was not applied")
	}
	copy := service.Config()
	copy.DenyCountries[0] = "CA"
	if got := service.Config().DenyCountries[0]; got != "US" {
		t.Fatalf("Config exposed mutable storage: got %q", got)
	}
}
