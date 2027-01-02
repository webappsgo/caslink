package service

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/config"
)

const (
	blocklistBuiltinID       = "firehol_level1"
	blocklistBuiltinURL      = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
	blocklistMaxAge          = 72 * time.Hour
	blocklistMaxBytes        = 64 << 20
	blocklistMaxDecodedBytes = 256 << 20
	blocklistCounterWindow   = 24 * time.Hour
)

type BlocklistSourceStats struct {
	ID             string     `json:"id"`
	Name           string     `json:"-"`
	Type           string     `json:"type"`
	URL            string     `json:"url"`
	Format         string     `json:"format"`
	Enabled        bool       `json:"enabled"`
	RuleCount      int        `json:"rule_count"`
	LastUpdated    *time.Time `json:"last_updated,omitempty"`
	LastError      string     `json:"last_error"`
	ErrorCode      string     `json:"error_code,omitempty"`
	Message        string     `json:"message,omitempty"`
	FileSize       int64      `json:"file_size"`
	SkippedEntries int        `json:"skipped_entries"`
	Status         string     `json:"status"`
}

type blocklistSnapshot struct {
	IPs     []netip.Prefix `json:"ips"`
	Domains []string       `json:"domains"`
}

type blocklistCounterBucket struct {
	second int64
	count  uint64
}

type blocklistCacheMetadata struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Format  string `json:"format"`
	Enabled *bool  `json:"enabled"`
}

type blocklistEntry struct {
	config.BlocklistExtraSource
	Builtin bool
}

type BlocklistManager struct {
	mu       sync.RWMutex
	dir      string
	policy   config.BlocklistsConfig
	entries  map[string]blocklistEntry
	retired  map[string]blocklistEntry
	data     map[string]blocklistSnapshot
	updated  map[string]time.Time
	lastErr  map[string]string
	skipped  map[string]int
	blocked  []blocklistCounterBucket
	client   *http.Client
	onUpdate func()
}

// SetUpdateCallback replaces the callback run after a blocklist update commits.
func (m *BlocklistManager) SetUpdateCallback(callback func()) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.onUpdate = callback
	m.mu.Unlock()
}

func NewBlocklistManager(dataDir string, policy config.BlocklistsConfig) (*BlocklistManager, error) {
	dir := filepath.Join(dataDir, "security", "blocklists")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	m := &BlocklistManager{dir: dir, policy: policy, entries: map[string]blocklistEntry{}, retired: map[string]blocklistEntry{}, data: map[string]blocklistSnapshot{}, updated: map[string]time.Time{}, lastErr: map[string]string{}, skipped: map[string]int{}, client: blocklistHTTPClient()}
	m.entries[blocklistBuiltinID] = blocklistEntry{BlocklistExtraSource: config.BlocklistExtraSource{ID: blocklistBuiltinID, Type: "ip", URL: blocklistBuiltinURL, Format: "plain"}, Builtin: true}
	for _, src := range policy.ExtraSources {
		m.entries[src.ID] = blocklistEntry{BlocklistExtraSource: src}
	}
	for id := range m.entries {
		entry := m.entries[id]
		if raw, err := os.ReadFile(filepath.Join(dir, id+".txt")); err == nil {
			if snap, skipped, parseErr := parseBlocklistFormat(raw, entry.Type, entry.Format); parseErr == nil {
				m.data[id] = snap
				m.skipped[id] = skipped
			}
		}
		if raw, err := os.ReadFile(filepath.Join(dir, id+".last_updated")); err == nil {
			m.updated[id], _ = time.Parse(time.RFC3339, strings.TrimSpace(string(raw)))
		}
		if !entry.Builtin {
			if err := m.persistSourceMetadata(entry.BlocklistExtraSource); err != nil {
				m.lastErr[id] = "persist_failed"
			}
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		name := file.Name()
		if file.IsDir() || !strings.HasSuffix(name, ".source.json") {
			continue
		}
		id := strings.TrimSuffix(name, ".source.json")
		if !safeBlocklistID(id) || id == blocklistBuiltinID {
			continue
		}
		if _, configured := m.entries[id]; configured {
			continue
		}
		metadata, readErr := os.ReadFile(filepath.Join(dir, name))
		if readErr != nil {
			continue
		}
		var cached blocklistCacheMetadata
		if json.Unmarshal(metadata, &cached) != nil || cached.ID != id || (cached.Type != "ip" && cached.Type != "domain") {
			continue
		}
		source := config.BlocklistExtraSource{ID: cached.ID, Type: cached.Type, Format: cached.Format, Enabled: cached.Enabled}
		raw, readErr := os.ReadFile(filepath.Join(dir, id+".txt"))
		if readErr != nil {
			continue
		}
		snapshot, skipped, parseErr := parseBlocklistFormat(raw, source.Type, source.Format)
		if parseErr != nil {
			continue
		}
		m.retired[id] = blocklistEntry{BlocklistExtraSource: source}
		m.data[id] = snapshot
		m.skipped[id] = skipped
		if raw, readErr := os.ReadFile(filepath.Join(dir, id+".last_updated")); readErr == nil {
			m.updated[id], _ = time.Parse(time.RFC3339, strings.TrimSpace(string(raw)))
		}
	}
	return m, nil
}

func safeBlocklistID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || (i > 0 && (r == '_' || r == '-')) {
			continue
		}
		return false
	}
	return true
}

func (m *BlocklistManager) persistSourceMetadata(source config.BlocklistExtraSource) error {
	if m.dir == "" || source.ID == blocklistBuiltinID {
		return nil
	}
	if !safeBlocklistID(source.ID) {
		return errors.New("invalid blocklist source id")
	}
	data, err := json.Marshal(blocklistCacheMetadata{ID: source.ID, Type: source.Type, Format: source.Format, Enabled: source.Enabled})
	if err != nil {
		return err
	}
	return atomicBlocklistWrite(filepath.Join(m.dir, source.ID+".source.json"), data)
}

func blocklistHTTPClient() *http.Client {
	tr := &http.Transport{Proxy: nil, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if !isPublicAvatarIP(net.IP(ip.AsSlice())) {
				return nil, errors.New("non-public destination")
			}
		}
		var last error
		for _, ip := range ips {
			c, e := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if e == nil {
				return c, nil
			}
			last = e
		}
		return nil, last
	}}
	return &http.Client{Transport: tr, Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// ValidateBlocklistURL rejects feeds whose current DNS answers include a
// non-public address. Fetches are separately pinned to validated answers.
func ValidateBlocklistURL(ctx context.Context, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return errors.New("invalid_url")
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil || len(ips) == 0 {
		return errors.New("host_unresolved")
	}
	for _, ip := range ips {
		if !isPublicAvatarIP(net.IP(ip.AsSlice())) {
			return errors.New("non_public_destination")
		}
	}
	return nil
}

func (m *BlocklistManager) Update(ctx context.Context, id string, force bool) (result BlocklistSourceStats) {
	m.mu.RLock()
	src, ok := m.entries[id]
	last := m.updated[id]
	m.mu.RUnlock()
	if !ok {
		return BlocklistSourceStats{ID: id, Name: id, Status: "error", LastError: "source_not_found", ErrorCode: "source_not_found", Message: "Blocklist source not found"}
	}
	if !force && !last.IsZero() && time.Since(last) < time.Hour {
		return m.sourceStats(src, "throttled")
	}
	u, err := url.Parse(src.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return m.setError(src, "invalid_url")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var raw []byte
	var payloadErr error
	err = httpretry.DoWithResponse(ctx, m.client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		req, requestErr := http.NewRequestWithContext(requestCtx, http.MethodGet, src.URL, nil)
		if requestErr != nil {
			return nil, requestErr
		}
		req.Header.Set("Accept-Encoding", "gzip")
		return req, nil
	}, func(response *http.Response) error {
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return httpretry.StatusError(response)
		}
		raw, payloadErr = readBlocklistPayload(u.Path, response.Header.Get("Content-Encoding"), response.Body, blocklistMaxBytes, blocklistMaxDecodedBytes)
		return payloadErr
	})
	if err != nil {
		if errors.Is(err, errBlocklistTooLarge) {
			return m.setError(src, "too_large")
		}
		if errors.Is(err, errBlocklistInvalidCompression) {
			return m.setError(src, "invalid_compression")
		}
		var status *httpretry.HTTPStatusError
		if errors.As(err, &status) {
			return m.setError(src, "http_error")
		}
		if payloadErr != nil {
			return m.setError(src, "read_failed")
		}
		return m.setError(src, "fetch_failed")
	}
	snap, skipped, err := parseBlocklistFormat(raw, src.Type, src.Format)
	if err != nil {
		return m.setError(src, "invalid_data")
	}
	if err = m.persistSourceMetadata(src.BlocklistExtraSource); err != nil {
		return m.setError(src, "persist_failed")
	}
	dataPath := filepath.Join(m.dir, id+".txt")
	previousData, previousErr := os.ReadFile(dataPath)
	if previousErr != nil && !errors.Is(previousErr, os.ErrNotExist) {
		return m.setError(src, "persist_failed")
	}
	if err = atomicBlocklistWrite(dataPath, raw); err != nil {
		return m.setError(src, "persist_failed")
	}
	now := time.Now().UTC()
	markerPath := filepath.Join(m.dir, id+".last_updated")
	if err = atomicBlocklistWrite(markerPath, []byte(now.Format(time.RFC3339))); err != nil {
		if previousErr == nil {
			_ = atomicBlocklistWrite(dataPath, previousData)
		} else {
			_ = os.Remove(dataPath)
		}
		return m.setError(src, "persist_failed")
	}
	m.mu.Lock()
	m.data[id] = snap
	m.updated[id] = now
	m.skipped[id] = skipped
	delete(m.lastErr, id)
	callback := m.onUpdate
	m.mu.Unlock()
	if callback != nil {
		callback()
	}
	return m.sourceStats(src, "ok")
}

var (
	errBlocklistTooLarge           = errors.New("blocklist exceeds size limit")
	errBlocklistInvalidCompression = errors.New("invalid blocklist compression")
)

func readBlocklistPayload(path, contentEncoding string, body io.Reader, transferredLimit, decodedLimit int64) ([]byte, error) {
	transferred, err := io.ReadAll(io.LimitReader(body, transferredLimit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(transferred)) > transferredLimit {
		return nil, errBlocklistTooLarge
	}
	if !strings.HasSuffix(strings.ToLower(path), ".gz") && !strings.EqualFold(strings.TrimSpace(contentEncoding), "gzip") {
		return transferred, nil
	}
	gz, err := gzip.NewReader(bytes.NewReader(transferred))
	if err != nil {
		return nil, errBlocklistInvalidCompression
	}
	decoded, readErr := io.ReadAll(io.LimitReader(gz, decodedLimit+1))
	closeErr := gz.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(decoded)) > decodedLimit {
		return nil, errBlocklistTooLarge
	}
	return decoded, nil
}

func (m *BlocklistManager) setError(src blocklistEntry, code string) BlocklistSourceStats {
	m.mu.Lock()
	m.lastErr[src.ID] = code
	m.mu.Unlock()
	return m.sourceStats(src, "error")
}
func atomicBlocklistWrite(path string, data []byte) (result error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".blocklist-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer func() {
		if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) && result == nil {
			result = err
		}
	}()
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}

func parseBlocklist(raw []byte, kind string) (blocklistSnapshot, int, error) {
	return parseBlocklistFormat(raw, kind, "auto")
}

func parseBlocklistFormat(raw []byte, kind, format string) (blocklistSnapshot, int, error) {
	var out blocklistSnapshot
	skipped := 0
	s := bufio.NewScanner(strings.NewReader(string(raw)))
	s.Buffer(make([]byte, 4096), 1<<20)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if kind == "ip" {
			fields := strings.Fields(line)
			if format == "hosts" {
				if len(fields) < 2 {
					skipped++
					continue
				}
				ip, err := netip.ParseAddr(fields[0])
				if err != nil {
					skipped++
					continue
				}
				p := netip.PrefixFrom(ip, ip.BitLen())
				if !safeBlocklistPrefix(p) {
					skipped++
					continue
				}
				out.IPs = append(out.IPs, p)
				continue
			}
			line = strings.SplitN(line, ";", 2)[0]
			line = strings.TrimSpace(line)
			if i := strings.IndexAny(line, " \t"); i >= 0 {
				line = line[:i]
			}
			p, e := netip.ParsePrefix(line)
			if format == "cidr" && e != nil {
				skipped++
				continue
			}
			if e != nil {
				ip, ie := netip.ParseAddr(line)
				if ie != nil {
					skipped++
					continue
				}
				p = netip.PrefixFrom(ip, ip.BitLen())
			}
			p = p.Masked()
			if !safeBlocklistPrefix(p) {
				skipped++
				continue
			}
			out.IPs = append(out.IPs, p)
		} else {
			if format == "cidr" || format == "hosts" {
				skipped++
				continue
			}
			if i := strings.IndexAny(line, " \t;"); i >= 0 {
				line = line[:i]
			}
			d, e := normalizeBlocklistDomain(line)
			if e != nil {
				skipped++
				continue
			}
			out.Domains = append(out.Domains, d)
		}
	}
	if s.Err() != nil {
		return out, skipped, s.Err()
	}
	if len(out.IPs)+len(out.Domains) == 0 {
		return out, skipped, errors.New("no valid entries")
	}
	return out, skipped, nil
}
func safeBlocklistPrefix(prefix netip.Prefix) bool {
	if !isPublicAvatarIP(net.IP(prefix.Addr().AsSlice())) {
		return false
	}
	for _, value := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"} {
		blocked := netip.MustParsePrefix(value)
		if prefix.Addr().Is4() != blocked.Addr().Is4() {
			continue
		}
		if blocked.Contains(prefix.Addr()) || prefix.Contains(blocked.Addr()) {
			return false
		}
	}
	return true
}
func normalizeBlocklistDomain(value string) (string, error) {
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	wild := strings.HasPrefix(value, "*.")
	if wild {
		value = strings.TrimPrefix(value, "*.")
	}
	if value == "" || strings.ContainsAny(value, "/:@ ") {
		return "", errors.New("invalid domain")
	}
	ascii, err := idna.Lookup.ToASCII(value)
	if err != nil {
		return "", err
	}
	if wild {
		suffix, icann := publicsuffix.PublicSuffix(ascii)
		if icann && suffix == ascii {
			return "", errors.New("public suffix wildcard")
		}
		return "*." + ascii, nil
	}
	return ascii, nil
}
func (m *BlocklistManager) CheckIP(ip netip.Addr) (bool, []string, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.policy.Enabled {
		return false, []string{}, ""
	}
	ids := []string{}
	matched := ""
	for id, s := range m.data {
		src, active := m.entries[id]
		if !active {
			src = m.retired[id]
		}
		if !src.Builtin && !src.IsEnabled() {
			continue
		}
		if src.Type != "ip" {
			continue
		}
		for _, p := range s.IPs {
			if p.Contains(ip) {
				ids = append(ids, id)
				if matched == "" {
					matched = p.String()
				}
				break
			}
		}
	}
	return len(ids) > 0, ids, matched
}
func (m *BlocklistManager) CheckDomain(raw string) (bool, []string) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return false, nil
	}
	if parsed, err := url.Parse(value); err == nil && parsed.Hostname() != "" {
		value = parsed.Hostname()
	} else if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.TrimSuffix(strings.ToLower(value), ".")
	if address, err := netip.ParseAddr(value); err == nil && address.IsValid() {
		return false, nil
	}
	value, err := idna.Lookup.ToASCII(value)
	if err != nil {
		return false, nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.policy.Enabled {
		return false, nil
	}
	matched := []string{}
	for id, snapshot := range m.data {
		source, active := m.entries[id]
		if !active {
			source = m.retired[id]
		}
		if source.Type != "domain" || (!source.Builtin && !source.IsEnabled()) {
			continue
		}
		for _, entry := range snapshot.Domains {
			if entry == value || strings.HasPrefix(entry, "*.") && value != strings.TrimPrefix(entry, "*.") && strings.HasSuffix(value, "."+strings.TrimPrefix(entry, "*.")) {
				matched = append(matched, id)
				break
			}
		}
	}
	return len(matched) > 0, matched
}
func (m *BlocklistManager) Stats() []BlocklistSourceStats {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.statsLocked()
}

func (m *BlocklistManager) statsLocked() []BlocklistSourceStats {
	out := make([]BlocklistSourceStats, 0, len(m.entries))
	if builtin, ok := m.entries[blocklistBuiltinID]; ok {
		out = append(out, m.sourceStatsLocked(builtin, ""))
	}
	for _, configured := range m.policy.ExtraSources {
		if source, ok := m.entries[configured.ID]; ok {
			out = append(out, m.sourceStatsLocked(source, ""))
		}
	}
	return out
}

func (m *BlocklistManager) HealthChecks() map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	checks := make(map[string]string)
	if !m.policy.Enabled {
		return checks
	}
	for _, source := range m.statsLocked() {
		checks["blocklist_"+source.ID] = source.Status
	}
	return checks
}

func (m *BlocklistManager) HealthCheckOrder() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.policy.Enabled {
		return nil
	}
	sources := m.statsLocked()
	order := make([]string, 0, len(sources))
	for _, source := range sources {
		order = append(order, "blocklist_"+source.ID)
	}
	return order
}
func (m *BlocklistManager) sourceStats(src blocklistEntry, status string) BlocklistSourceStats {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sourceStatsLocked(src, status)
}
func (m *BlocklistManager) sourceStatsLocked(src blocklistEntry, status string) BlocklistSourceStats {
	snap := m.data[src.ID]
	updated := m.updated[src.ID]
	var updatedAt *time.Time
	if !updated.IsZero() {
		updatedCopy := updated
		updatedAt = &updatedCopy
	}
	if status == "" {
		status = "ok"
		if len(snap.IPs)+len(snap.Domains) == 0 || updated.IsZero() || time.Since(updated) > blocklistMaxAge || m.lastErr[src.ID] != "" {
			status = "degraded"
		}
	}
	fi, _ := os.Stat(filepath.Join(m.dir, src.ID+".txt"))
	var size int64
	if fi != nil {
		size = fi.Size()
	}
	errorCode := m.lastErr[src.ID]
	return BlocklistSourceStats{ID: src.ID, Name: src.ID, Type: src.Type, URL: src.URL, Format: src.Format, Enabled: src.Builtin || src.IsEnabled(), RuleCount: len(snap.IPs) + len(snap.Domains), LastUpdated: updatedAt, LastError: errorCode, ErrorCode: errorCode, Message: blocklistErrorMessage(errorCode), FileSize: size, SkippedEntries: m.skipped[src.ID], Status: status}
}

func blocklistErrorMessage(code string) string {
	switch code {
	case "":
		return ""
	case "invalid_url", "non_public_destination":
		return "The source URL is not allowed"
	case "too_large":
		return "The downloaded source exceeds the size limit"
	case "invalid_data":
		return "The downloaded source contains no valid entries"
	default:
		return "The source could not be updated"
	}
}
func (m *BlocklistManager) UpdateAll(ctx context.Context, force bool) []BlocklistSourceStats {
	m.mu.RLock()
	ids := []string{}
	for id, s := range m.entries {
		if s.Builtin || s.IsEnabled() {
			ids = append(ids, id)
		}
	}
	m.mu.RUnlock()
	out := make([]BlocklistSourceStats, 0, len(ids))
	for _, id := range ids {
		out = append(out, m.Update(ctx, id, force))
	}
	return out
}

func (m *BlocklistManager) SetPolicy(policy config.BlocklistsConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.skipped == nil {
		m.skipped = make(map[string]int)
	}
	m.policy = policy
	for id, src := range m.entries {
		if src.Builtin {
			continue
		}
		if !hasConfiguredBlocklistSource(policy.ExtraSources, id) {
			m.retired[id] = src
			delete(m.entries, id)
		}
	}
	for _, src := range policy.ExtraSources {
		m.entries[src.ID] = blocklistEntry{BlocklistExtraSource: src}
		delete(m.retired, src.ID)
		if err := m.persistSourceMetadata(src); err != nil {
			m.lastErr[src.ID] = "persist_failed"
		}
		if raw, err := os.ReadFile(filepath.Join(m.dir, src.ID+".txt")); err == nil {
			if snapshot, skipped, parseErr := parseBlocklistFormat(raw, src.Type, src.Format); parseErr == nil {
				m.data[src.ID] = snapshot
				m.skipped[src.ID] = skipped
			}
		}
	}
}

func hasConfiguredBlocklistSource(sources []config.BlocklistExtraSource, id string) bool {
	for _, source := range sources {
		if source.ID == id {
			return true
		}
	}
	return false
}

func (m *BlocklistManager) ValidateSourceData(id, kind, format string) error {
	raw, err := os.ReadFile(filepath.Join(m.dir, id+".txt"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, _, err = parseBlocklistFormat(raw, kind, format)
	return err
}

func (m *BlocklistManager) Policy() config.BlocklistsConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.policy
}

func (m *BlocklistManager) RecordBlocked() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.blocked) == 0 {
		m.blocked = make([]blocklistCounterBucket, int(blocklistCounterWindow/time.Second))
	}
	second := time.Now().UTC().Unix()
	bucket := &m.blocked[second%int64(len(m.blocked))]
	if bucket.second != second {
		bucket.second = second
		bucket.count = 0
	}
	bucket.count++
}

func (m *BlocklistManager) BlockedToday() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.blocked) == 0 {
		return 0
	}
	now := time.Now().UTC().Unix()
	cutoff := now - int64(blocklistCounterWindow/time.Second)
	var count uint64
	for i := range m.blocked {
		bucket := &m.blocked[i]
		if bucket.second < cutoff || bucket.second > now {
			bucket.second = 0
			bucket.count = 0
			continue
		}
		count += bucket.count
	}
	if count > uint64(^uint(0)>>1) {
		return int(^uint(0) >> 1)
	}
	return int(count)
}

func (m *BlocklistManager) LoadMissing(ctx context.Context) []BlocklistSourceStats {
	m.mu.RLock()
	ids := []string{}
	for id, src := range m.entries {
		if (src.Builtin || src.IsEnabled()) && len(m.data[id].IPs)+len(m.data[id].Domains) == 0 {
			ids = append(ids, id)
		}
	}
	m.mu.RUnlock()
	out := make([]BlocklistSourceStats, 0, len(ids))
	for _, id := range ids {
		out = append(out, m.Update(ctx, id, false))
	}
	return out
}

// NeedsInitialDownload reports whether an enabled source has no usable data.
func (m *BlocklistManager) NeedsInitialDownload() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for id, src := range m.entries {
		if (src.Builtin || src.IsEnabled()) && len(m.data[id].IPs)+len(m.data[id].Domains) == 0 {
			return true
		}
	}
	return false
}
