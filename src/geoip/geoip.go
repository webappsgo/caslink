// Package geoip downloads and serves the ip-location-db MMDB databases used
// by caslink for country/city/ASN lookups (AI.md PART 20).
//
// Databases are never embedded. They are downloaded on first run and refreshed
// weekly; validated files are atomically replaced beneath
// {data_dir}/security/geoip. Lookups use the pure-Go MMDB reader.
package geoip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/config"
)

type torRequestKey struct{}

// WithTorRequest marks a request whose Host exactly matched the active onion
// service hostname after trusted-proxy resolution.
func WithTorRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, torRequestKey{}, true)
}

// IsTorRequest reports the internal Tor-host classification for this request.
func IsTorRequest(ctx context.Context) bool {
	value, _ := ctx.Value(torRequestKey{}).(bool)
	return value
}

// downloadTimeout caps each individual database download.
const downloadTimeout = 5 * time.Minute

// Sources maps database name → CDN URL (sapics/ip-location-db).
type databaseSource struct {
	id, file, databaseType, url string
	knownIP                     net.IP
}

var sources = []databaseSource{
	{"asn", "origin-asn.mmdb", "ASN (compat=GeoLite2-ASN)", "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb", net.ParseIP("8.8.8.8")},
	{"country", "user-country.mmdb", "Country (compat=GeoLite2-Country)", "https://github.com/sapics/ip-location-db/releases/download/latest/user-country.mmdb", net.ParseIP("8.8.8.8")},
	{"city_ipv4", "dbip-city-ipv4.mmdb", "city ipv4", "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv4.mmdb", net.ParseIP("8.8.8.8")},
	{"city_ipv6", "dbip-city-ipv6.mmdb", "city ipv6", "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv6.mmdb", net.ParseIP("2001:4860:4860::8888")},
}

// Service holds the configured GeoIP directory and selection. Lookups are
// safe for concurrent use.
type Service struct {
	dir string
	cfg config.GeoIPConfig

	mu         sync.RWMutex
	countryDB  *maxminddb.Reader
	cityIPv4DB *maxminddb.Reader
	cityIPv6DB *maxminddb.Reader
	asnDB      *maxminddb.Reader
	onUpdate   func()
}

// CityResult holds the subset of fields the application records for a click.
type CityResult struct {
	CountryCode string
	City        string
	State1      string
	State2      string
	Postcode    string
	Latitude    float64
	Longitude   float64
	Timezone    string
}

type ASNResult struct {
	Number       uint
	Organization string
}

func isLookupIP(ip net.IP) bool {
	return ip != nil && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast()
}

// openReader opens an MMDB file if it exists. Returns (nil, nil) when the file
// is absent so callers can treat geo lookup as best-effort.
func openReader(path string) (*maxminddb.Reader, error) {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, err
	}
	return r, nil
}

// loadReaders opens (or re-opens) the MMDB readers for country/city/ASN.
// Safe to call repeatedly; closes any previously held readers first.
func (s *Service) loadReaders() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range []**maxminddb.Reader{&s.countryDB, &s.cityIPv4DB, &s.cityIPv6DB, &s.asnDB} {
		if *r != nil {
			_ = (*r).Close()
			*r = nil
		}
	}
	if rdr, err := openReader(filepath.Join(s.dir, "user-country.mmdb")); err == nil {
		s.countryDB = rdr
	} else {
		log.Printf("[geoip] open user-country.mmdb: %v", err)
	}
	if rdr, err := openReader(filepath.Join(s.dir, "dbip-city-ipv4.mmdb")); err == nil {
		s.cityIPv4DB = rdr
	} else {
		log.Printf("[geoip] open dbip-city-ipv4.mmdb: %v", err)
	}
	if rdr, err := openReader(filepath.Join(s.dir, "dbip-city-ipv6.mmdb")); err == nil {
		s.cityIPv6DB = rdr
	} else {
		log.Printf("[geoip] open dbip-city-ipv6.mmdb: %v", err)
	}
	if rdr, err := openReader(filepath.Join(s.dir, "origin-asn.mmdb")); err == nil {
		s.asnDB = rdr
	} else {
		log.Printf("[geoip] open origin-asn.mmdb: %v", err)
	}
}

// Close releases all open MMDB readers.
func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range []**maxminddb.Reader{&s.countryDB, &s.cityIPv4DB, &s.cityIPv6DB, &s.asnDB} {
		if *r != nil {
			_ = (*r).Close()
			*r = nil
		}
	}
	return nil
}

// New returns an always-active service using the fixed database directory
// beneath dataDir.
func New(cfg config.GeoIPConfig, dataDir string) (*Service, error) {
	dir := filepath.Join(dataDir, "security", "geoip")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("geoip: create dir %q: %w", dir, err)
	}
	s := &Service{dir: dir, cfg: cloneConfig(cfg)}
	// Best-effort: if any databases already exist on disk, open them now.
	s.loadReaders()
	return s, nil
}

// Dir returns the resolved database directory.
func (s *Service) Dir() string { return s.dir }

// Config returns the current policy without exposing mutable slices/maps.
func (s *Service) Config() config.GeoIPConfig {
	if s == nil {
		return config.GeoIPConfig{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneConfig(s.cfg)
}

// SetConfig atomically replaces the live operator policy.
func (s *Service) SetConfig(cfg config.GeoIPConfig) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.cfg = cloneConfig(cfg)
	s.mu.Unlock()
}

func cloneConfig(cfg config.GeoIPConfig) config.GeoIPConfig {
	cfg.DenyCountries = append([]string{}, cfg.DenyCountries...)
	cfg.AllowCountries = append([]string{}, cfg.AllowCountries...)
	cfg.ContentRestrictions = cloneStringSlices(cfg.ContentRestrictions)
	cfg.Presets = cloneStringSlices(cfg.Presets)
	return cfg
}

func cloneStringSlices(source map[string][]string) map[string][]string {
	copy := make(map[string][]string, len(source))
	for key, values := range source {
		copy[key] = append([]string(nil), values...)
	}
	return copy
}

// Enabled reports whether the service is configured to run.
func (s *Service) Enabled() bool { return s != nil }

// SetUpdateCallback replaces the callback run after one or more databases update.
func (s *Service) SetUpdateCallback(callback func()) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.onUpdate = callback
	s.mu.Unlock()
}

// selected returns the subset of database names enabled in config.
func (s *Service) selected() []string {
	if s == nil {
		return nil
	}
	return []string{"asn", "country", "city_ipv4", "city_ipv6"}
}

// Update downloads (or refreshes) every enabled database. Errors per database
// are logged but do not abort the run; a single CDN hiccup must not prevent
// the other three databases from refreshing.
func (s *Service) Update(ctx context.Context) error {
	if !s.Enabled() {
		return nil
	}
	var lastErr error
	updated := false
	for _, id := range s.selected() {
		source := sourceByID(id)
		if source == nil {
			continue
		}
		if err := s.downloadOne(ctx, *source); err != nil {
			log.Printf("[geoip] update %s: %v", id, err)
			lastErr = err
		} else {
			log.Printf("[geoip] update %s: OK", id)
			updated = true
		}
	}
	// Re-open MMDB readers so subsequent lookups use the freshly downloaded files.
	s.loadReaders()
	if updated {
		s.mu.RLock()
		callback := s.onUpdate
		s.mu.RUnlock()
		if callback != nil {
			callback()
		}
	}
	return lastErr
}

// downloadOne fetches url and writes it atomically to {dir}/{name}.mmdb.
func sourceByID(id string) *databaseSource {
	for i := range sources {
		if sources[i].id == id {
			return &sources[i]
		}
	}
	return nil
}

func (s *Service) downloadOne(ctx context.Context, source databaseSource) error {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()

	dst := filepath.Join(s.dir, source.file)
	var tmpName string
	err := httpretry.DoWithResponse(ctx, http.DefaultClient, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(requestCtx, http.MethodGet, source.url, nil)
	}, func(response *http.Response) error {
		if response.StatusCode != http.StatusOK {
			return httpretry.StatusError(response)
		}
		if tmpName != "" {
			if err := os.Remove(tmpName); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove incomplete download: %w", err)
			}
			tmpName = ""
		}
		tmp, err := os.CreateTemp(s.dir, "."+source.id+"-*.mmdb")
		if err != nil {
			return fmt.Errorf("create temp: %w", err)
		}
		tmpName = tmp.Name()
		// Cap copy at 200 MB so a malicious CDN response cannot exhaust disk.
		const maxBytes = 200 * 1024 * 1024
		written, copyErr := io.Copy(tmp, io.LimitReader(response.Body, maxBytes+1))
		closeErr := tmp.Close()
		if copyErr != nil || closeErr != nil {
			removeErr := os.Remove(tmpName)
			if removeErr == nil || errors.Is(removeErr, os.ErrNotExist) {
				tmpName = ""
			}
			return errors.Join(copyErr, closeErr, removeErr)
		}
		if written > maxBytes {
			return fmt.Errorf("download exceeds %d bytes", maxBytes)
		}
		return nil
	})
	if err != nil {
		if tmpName != "" {
			if removeErr := os.Remove(tmpName); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				err = errors.Join(err, fmt.Errorf("remove incomplete download: %w", removeErr))
			}
		}
		return fmt.Errorf("fetch: %w", err)
	}
	defer func() {
		_ = os.Remove(tmpName)
	}()
	if err := os.Chmod(tmpName, 0o640); err != nil {
		return fmt.Errorf("chmod: %w", err)
	}
	if err := validateDatabase(tmpName, source); err != nil {
		return fmt.Errorf("validate %s: %w", source.id, err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	if err := writeMarker(filepath.Join(s.dir, source.id+".last_updated"), time.Now().UTC()); err != nil {
		return fmt.Errorf("write freshness marker: %w", err)
	}
	return nil
}

func validateDatabase(path string, source databaseSource) (resultErr error) {
	reader, err := maxminddb.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := reader.Close(); resultErr == nil && closeErr != nil {
			resultErr = fmt.Errorf("close database: %w", closeErr)
		}
	}()
	metadata := reader.Metadata
	if metadata.DatabaseType != source.databaseType {
		return fmt.Errorf("database_type %q, want %q", metadata.DatabaseType, source.databaseType)
	}
	buildTime := time.Unix(int64(metadata.BuildEpoch), 0)
	if metadata.BuildEpoch == 0 || buildTime.After(time.Now().Add(24*time.Hour)) || metadata.NodeCount == 0 || metadata.RecordSize < 24 {
		return fmt.Errorf("invalid MMDB metadata")
	}
	var record map[string]any
	if err := reader.Lookup(source.knownIP, &record); err != nil {
		return fmt.Errorf("known-address lookup: %w", err)
	}
	return nil
}

func writeMarker(path string, updated time.Time) error {
	marker, err := os.CreateTemp(filepath.Dir(path), ".geoip-marker-*")
	if err != nil {
		return err
	}
	tempPath := marker.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if _, err := fmt.Fprintln(marker, updated.UTC().Format(time.RFC3339)); err != nil {
		_ = marker.Close()
		return err
	}
	if err := marker.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tempPath, 0o640); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}

// LastUpdate returns the modification time of the most recently refreshed
// database, or zero time if no database has been downloaded yet.
func (s *Service) LastUpdate() time.Time {
	if s == nil {
		return time.Time{}
	}
	var newest time.Time
	for _, source := range sources {
		fi, err := os.Stat(filepath.Join(s.dir, source.id+".last_updated"))
		if err != nil {
			continue
		}
		if fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
	}
	return newest
}

// DatabaseStale reports whether a source marker is missing or older than the
// 21-day freshness window defined by PART 20.
func (s *Service) DatabaseStale(id string, now time.Time) bool {
	if s == nil || sourceByID(id) == nil {
		return true
	}
	info, err := os.Stat(filepath.Join(s.dir, id+".last_updated"))
	return err != nil || now.Sub(info.ModTime()) > 21*24*time.Hour
}

// NeedsUpdate reports whether any source is absent or past its freshness
// window, including on a first run.
func (s *Service) NeedsUpdate(now time.Time) bool {
	if s == nil {
		return false
	}
	for _, source := range sources {
		if s.DatabaseStale(source.id, now) {
			return true
		}
	}
	return false
}

// NeedsInitialDownload reports whether any selected database file is absent.
func (s *Service) NeedsInitialDownload() bool {
	if s == nil {
		return false
	}
	for _, id := range s.selected() {
		source := sourceByID(id)
		if source == nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(s.dir, source.file)); err != nil {
			return true
		}
	}
	return false
}

// HealthChecks returns source-specific status fields for the health endpoint.
func (s *Service) HealthChecks(now time.Time) map[string]string {
	checks := make(map[string]string, len(sources))
	for _, source := range sources {
		status := "ok"
		if s == nil || s.DatabaseStale(source.id, now) {
			status = "degraded"
		} else {
			path := filepath.Join(s.dir, source.file)
			reader, err := maxminddb.Open(path)
			if err != nil {
				status = "degraded"
			} else {
				metadata := reader.Metadata
				if metadata.DatabaseType != source.databaseType || metadata.BuildEpoch == 0 || metadata.NodeCount == 0 || metadata.RecordSize < 24 {
					status = "degraded"
				}
				_ = reader.Close()
			}
		}
		checks["geoip_"+source.id] = status
	}
	return checks
}

func (s *Service) HealthCheckOrder() []string {
	order := make([]string, 0, len(sources))
	for _, source := range sources {
		order = append(order, "geoip_"+source.id)
	}
	return order
}

// CountryAllowed evaluates the deny/allow lists from PART 20. Returns true
// when no country information is available (graceful degradation per spec —
// "if the country database is missing, country blocking fails open").
func (s *Service) CountryAllowed(ip net.IP) bool {
	if s == nil {
		return true
	}
	cfg := s.Config()
	// Private/internal IPs are never country-blocked (PART 20).
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	code := s.LookupCountry(ip)
	if code == "" {
		s.mu.RLock()
		available := s.countryDB != nil
		s.mu.RUnlock()
		if !available {
			return true
		}
		return cfg.UnknownBehavior != "block"
	}
	code = strings.ToUpper(code)
	// Allowlist mode wins when both set.
	if len(cfg.AllowCountries) > 0 {
		for _, c := range cfg.AllowCountries {
			if strings.EqualFold(c, code) {
				return true
			}
		}
		return false
	}
	for _, c := range cfg.DenyCountries {
		if strings.EqualFold(c, code) {
			return false
		}
	}
	return true
}

// TorAllowed reports the configured policy for requests addressed to the
// active hidden-service hostname.
func (s *Service) TorAllowed() bool {
	if s == nil {
		return true
	}
	return s.Config().TorBehavior != "block"
}

// ContentAllowed enforces explicit operator restrictions for one stable
// public-content identifier and a country, UNKNOWN, or TOR location.
func (s *Service) ContentAllowed(location, contentID string) bool {
	if s == nil {
		return true
	}
	policy := s.Config()
	location = strings.ToUpper(strings.TrimSpace(location))
	for _, restricted := range policy.ContentRestrictions[location] {
		if restricted == contentID {
			return false
		}
	}
	return true
}

// LookupCountry returns the ISO 3166-1 alpha-2 country code for ip, or "" when
// the database is absent or the IP is not present. Uses the
// github.com/oschwald/maxminddb-golang pure-Go reader (CGO_ENABLED=0 safe).
func (s *Service) LookupCountry(ip net.IP) string {
	if s == nil || !isLookupIP(ip) {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.countryDB == nil {
		return ""
	}
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := s.countryDB.Lookup(ip, &rec); err != nil {
		return ""
	}
	return strings.ToUpper(rec.Country.ISOCode)
}

// LookupCity returns the country code and city name for ip. Both fields may be
// empty when the database is absent, the IP is not present, or the record
// lacks the field.
func (s *Service) LookupCity(ip net.IP) CityResult {
	if s == nil || !isLookupIP(ip) {
		return CityResult{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	cityDB := s.cityIPv4DB
	if ip.To4() == nil {
		cityDB = s.cityIPv6DB
	}
	if cityDB == nil {
		// Fall back to country-only DB so callers still get a country code.
		if s.countryDB == nil {
			return CityResult{}
		}
		return CityResult{CountryCode: s.LookupCountryLocked(ip)}
	}
	var rec struct {
		CountryCode string  `maxminddb:"country_code"`
		City        string  `maxminddb:"city"`
		State1      string  `maxminddb:"state1"`
		State2      string  `maxminddb:"state2"`
		Postcode    string  `maxminddb:"postcode"`
		Latitude    float64 `maxminddb:"latitude"`
		Longitude   float64 `maxminddb:"longitude"`
		Timezone    string  `maxminddb:"timezone"`
	}
	if err := cityDB.Lookup(ip, &rec); err != nil {
		return CityResult{}
	}
	return CityResult{CountryCode: strings.ToUpper(rec.CountryCode), City: rec.City, State1: rec.State1, State2: rec.State2, Postcode: rec.Postcode, Latitude: rec.Latitude, Longitude: rec.Longitude, Timezone: rec.Timezone}
}

// LookupASN returns the origin autonomous system number and organization.
func (s *Service) LookupASN(ip net.IP) ASNResult {
	if s == nil || !isLookupIP(ip) {
		return ASNResult{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.asnDB == nil {
		return ASNResult{}
	}
	var record struct {
		Number       uint   `maxminddb:"autonomous_system_number"`
		Organization string `maxminddb:"autonomous_system_organization"`
	}
	if err := s.asnDB.Lookup(ip, &record); err != nil {
		return ASNResult{}
	}
	return ASNResult{Number: record.Number, Organization: record.Organization}
}

// LookupCountryLocked is LookupCountry without taking the lock — callers must
// already hold s.mu (read or write).
func (s *Service) LookupCountryLocked(ip net.IP) string {
	if s == nil || !isLookupIP(ip) || s.countryDB == nil {
		return ""
	}
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := s.countryDB.Lookup(ip, &rec); err != nil {
		return ""
	}
	return strings.ToUpper(rec.Country.ISOCode)
}

// DatabaseStatuses reports the public metadata for each configured source.
func (s *Service) DatabaseStatuses() []map[string]any {
	if s == nil {
		return []map[string]any{}
	}
	statuses := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		status := map[string]any{"file": source.file, "database_type": "", "build_epoch": int64(0), "size": int64(0)}
		path := filepath.Join(s.dir, source.file)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			status["size"] = info.Size()
			if reader, err := maxminddb.Open(path); err == nil {
				status["database_type"] = reader.Metadata.DatabaseType
				status["build_epoch"] = int64(reader.Metadata.BuildEpoch)
				_ = reader.Close()
			}
		}
		statuses = append(statuses, status)
	}
	return statuses
}

// ErrDatabaseMissing is returned when a required MMDB file is absent.
var ErrDatabaseMissing = errors.New("geoip: database missing")
