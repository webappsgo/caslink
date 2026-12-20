package securitydata

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pageSize            = 2000
	maxAge              = 72 * time.Hour
	trivyLayerMediaType = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"
)

type NVDConfig struct {
	Source      string
	APIKey      string
	FilterByCPE bool
}
type TrivyConfig struct {
	Enabled bool
	Source  string
}
type Config struct {
	NVD     NVDConfig
	Trivy   TrivyConfig
	DataDir string
	Warnf   func(string, ...any)
}
type Manager struct {
	cfg         Config
	client      *http.Client
	now         func() time.Time
	mu          sync.Mutex
	lastRequest time.Time
}

type retryableError struct{ err error }

func (e retryableError) Error() string { return e.err.Error() }
func (e retryableError) Unwrap() error { return e.err }
func Retryable(err error) bool         { var target retryableError; return errors.As(err, &target) }
func retryable(err error) error {
	if err == nil {
		return nil
	}
	return retryableError{err: err}
}

type nvdEnvelope struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE json.RawMessage `json:"cve"`
	} `json:"vulnerabilities"`
}
type cveRecord struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
}

type nvdWindowResult struct {
	records      map[string]json.RawMessage
	skipped      int
	firstSkipped string
}
type trivyManifest struct {
	SchemaVersion int    `json:"schemaVersion"`
	MediaType     string `json:"mediaType"`
	Layers        []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
	} `json:"layers"`
}
type trivyMetadata struct {
	NextUpdate time.Time `json:"NextUpdate"`
}

func New(cfg Config) *Manager {
	return &Manager{cfg: cfg, client: &http.Client{Timeout: 5 * time.Minute}, now: time.Now}
}

// NeedsInitialNVDDownload reports whether no valid CVE database is available.
// The scheduler uses this during startup so a first run does not wait for the
// next daily cve_update occurrence.
func (m *Manager) NeedsInitialNVDDownload() bool {
	if m == nil {
		return true
	}
	path := filepath.Join(m.cfg.DataDir, "security", "cve", "nvd.json")
	_, _, err := readCVEFile(path)
	return err != nil
}

func (m *Manager) Update(ctx context.Context) error {
	if err := m.updateNVD(ctx); err != nil {
		return err
	}
	if m.cfg.Trivy.Enabled {
		if err := m.updateTrivy(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) updateNVD(ctx context.Context) error {
	if strings.TrimSpace(m.cfg.NVD.Source) == "" {
		return errors.New("NVD source is empty")
	}
	dir := filepath.Join(m.cfg.DataDir, "security", "cve")
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	path := filepath.Join(dir, "nvd.json")
	oldFile, oldFileErr := os.ReadFile(path)
	if oldFileErr != nil && !errors.Is(oldFileErr, os.ErrNotExist) {
		return fmt.Errorf("read last-good NVD file: %w", oldFileErr)
	}
	oldIDs := make(map[string]json.RawMessage)
	oldDatasetValid := false
	if oldFileErr == nil {
		_, records, parseErr := readCVEFile(path)
		if parseErr == nil {
			oldIDs = records
			oldDatasetValid = true
		}
	}
	marker, markerErr := os.ReadFile(filepath.Join(dir, ".last_updated"))
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return fmt.Errorf("read NVD freshness marker: %w", markerErr)
	}
	start := m.now().UTC()
	windows := make([][2]time.Time, 0)
	if !oldDatasetValid || len(marker) == 0 {
		windows = append(windows, [2]time.Time{{}, start})
	} else if parsed, e := time.Parse(time.RFC3339, string(marker)); e == nil {
		from := parsed.UTC()
		for from.Before(start) {
			to := from.Add(120 * 24 * time.Hour)
			if to.After(start) {
				to = start
			}
			windows = append(windows, [2]time.Time{from, to})
			from = to
		}
	} else {
		windows = append(windows, [2]time.Time{{}, start})
	}
	merged := make(map[string]json.RawMessage, len(oldIDs))
	skippedRecords := 0
	firstSkippedID := ""
	for id, rec := range oldIDs {
		merged[id] = rec
	}
	for _, window := range windows {
		result, e := m.fetchWindow(ctx, window[0], window[1])
		skippedRecords += result.skipped
		if firstSkippedID == "" {
			firstSkippedID = result.firstSkipped
		}
		if e != nil {
			m.warnNVDSkipped(skippedRecords, firstSkippedID)
			return e
		}
		for id, record := range result.records {
			merged[id] = record
		}
	}
	m.warnNVDSkipped(skippedRecords, firstSkippedID)
	ids := make([]string, 0, len(merged))
	for id := range merged {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	encoded, err := json.Marshal(mergedRecords(merged, ids))
	if err != nil {
		return err
	}
	if err := atomicWrite(path, encoded, 0600); err != nil {
		return err
	}
	if err := atomicWrite(filepath.Join(dir, ".last_updated"), []byte(m.now().UTC().Format(time.RFC3339)), 0600); err != nil {
		markerErr := fmt.Errorf("write NVD freshness marker: %w", err)
		if len(oldFile) > 0 {
			if restoreErr := atomicWrite(path, oldFile, 0600); restoreErr != nil {
				return errors.Join(markerErr, fmt.Errorf("restore last-good NVD data: %w", restoreErr))
			}
		} else {
			if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				return errors.Join(markerErr, fmt.Errorf("remove incomplete first NVD dataset: %w", removeErr))
			}
		}
		return markerErr
	}
	return nil
}

func (m *Manager) warnNVDSkipped(count int, firstID string) {
	if count > 0 && m.cfg.Warnf != nil {
		m.cfg.Warnf("WARN cve_update: skipped %d NVD records with invalid timestamps; first CVE id %s", count, firstID)
	}
}

func (m *Manager) fetchWindow(ctx context.Context, from, to time.Time) (nvdWindowResult, error) {
	out := nvdWindowResult{records: map[string]json.RawMessage{}}
	start := 0
	total := -1
	for total < 0 || start < total {
		if err := m.waitRate(ctx); err != nil {
			return nvdWindowResult{}, err
		}
		u, err := url.Parse(m.cfg.NVD.Source)
		if err != nil {
			return nvdWindowResult{}, errors.New("invalid NVD source URL")
		}
		q := u.Query()
		q.Set("resultsPerPage", strconv.Itoa(pageSize))
		q.Set("startIndex", strconv.Itoa(start))
		if !from.IsZero() {
			q.Set("lastModStartDate", from.Format("2006-01-02T15:04:05.000Z"))
			q.Set("lastModEndDate", to.Format("2006-01-02T15:04:05.000Z"))
		}
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nvdWindowResult{}, err
		}
		if m.cfg.NVD.APIKey != "" {
			req.Header.Set("apiKey", m.cfg.NVD.APIKey)
		}
		resp, err := m.client.Do(req)
		if err != nil {
			var networkErr net.Error
			if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &networkErr) && networkErr.Timeout()) {
				return nvdWindowResult{}, retryable(fmt.Errorf("NVD request timed out: %w", err))
			}
			return nvdWindowResult{}, fmt.Errorf("NVD request failed: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, (64<<20)+1))
		closeErr := resp.Body.Close()
		if readErr != nil {
			return nvdWindowResult{}, retryable(fmt.Errorf("NVD response body read failed: %w", readErr))
		}
		if closeErr != nil {
			return nvdWindowResult{}, retryable(fmt.Errorf("NVD response body close failed: %w", closeErr))
		}
		if len(body) > 64<<20 {
			return nvdWindowResult{}, retryable(errors.New("oversized NVD response body"))
		}
		if resp.ContentLength > int64(len(body)) {
			return nvdWindowResult{}, retryable(errors.New("short NVD response body"))
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			statusErr := fmt.Errorf("NVD returned HTTP %d", resp.StatusCode)
			if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
				return nvdWindowResult{}, retryable(statusErr)
			}
			return nvdWindowResult{}, statusErr
		}
		var page nvdEnvelope
		if err := json.Unmarshal(body, &page); err != nil {
			return nvdWindowResult{}, fmt.Errorf("invalid NVD response: %w", err)
		}
		if page.StartIndex != start || page.TotalResults < 0 || start+len(page.Vulnerabilities) > page.TotalResults || (len(page.Vulnerabilities) == 0 && start < page.TotalResults) {
			return nvdWindowResult{}, errors.New("incomplete NVD pagination response")
		}
		if total < 0 {
			total = page.TotalResults
		}
		if total != page.TotalResults {
			return nvdWindowResult{}, errors.New("NVD total changed during pagination")
		}
		validOnPage := 0
		for _, entry := range page.Vulnerabilities {
			var record cveRecord
			if err := json.Unmarshal(entry.CVE, &record); err != nil {
				out.skipped++
				if out.firstSkipped == "" {
					out.firstSkipped = "unknown"
				}
				continue
			}
			id := strings.TrimSpace(record.ID)
			if id == "" || !validNVDTimestamp(record.Published) || !validNVDTimestamp(record.LastModified) {
				out.skipped++
				if out.firstSkipped == "" {
					out.firstSkipped = id
					if out.firstSkipped == "" {
						out.firstSkipped = "unknown"
					}
				}
				continue
			}
			out.records[id] = append(json.RawMessage(nil), entry.CVE...)
			validOnPage++
		}
		if len(page.Vulnerabilities) > 0 && validOnPage == 0 {
			return out, errors.New("NVD page contained no records with valid timestamps")
		}
		start += len(page.Vulnerabilities)
		if len(page.Vulnerabilities) == 0 && total == 0 {
			break
		}
	}
	return out, nil
}

func validNVDTimestamp(value string) bool {
	value = strings.TrimSpace(value)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05"} {
		if _, err := time.Parse(layout, value); err == nil {
			return true
		}
	}
	return false
}

func (m *Manager) waitRate(ctx context.Context) error {
	m.mu.Lock()
	interval := 6 * time.Second
	if m.cfg.NVD.APIKey != "" {
		interval = 600 * time.Millisecond
	}
	wait := time.Until(m.lastRequest.Add(interval))
	if m.lastRequest.IsZero() {
		wait = 0
	}
	if wait < 0 {
		wait = 0
	}
	m.mu.Unlock()
	if wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	m.mu.Lock()
	m.lastRequest = m.now()
	m.mu.Unlock()
	return nil
}

func (m *Manager) updateTrivy(ctx context.Context) error {
	ref := strings.TrimPrefix(strings.TrimSpace(m.cfg.Trivy.Source), "https://")
	ref = strings.TrimPrefix(ref, "oci://")
	tagColon := strings.LastIndex(ref, ":")
	if tagColon <= strings.LastIndex(ref, "/") {
		return errors.New("trivy source must be an OCI repository with a tag")
	}
	repo, tag := ref[:tagColon], ref[tagColon+1:]
	if tag == "" {
		return errors.New("trivy source must include an OCI tag")
	}
	base := "https://" + strings.Split(repo, "/")[0]
	name := strings.Join(strings.Split(repo, "/")[1:], "/")
	dir := filepath.Join(m.cfg.DataDir, "security", "trivy")
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	if dbInfo, dbErr := os.Stat(filepath.Join(dir, "trivy.db")); dbErr == nil && dbInfo.Size() > 0 {
		if data, err := os.ReadFile(filepath.Join(dir, "metadata.json")); err == nil {
			var metadata trivyMetadata
			if json.Unmarshal(data, &metadata) == nil && metadata.NextUpdate.After(m.now()) {
				return nil
			}
		}
	}
	manifestURL := base + "/v2/" + name + "/manifests/" + tag
	resp, err := m.registryRequest(ctx, manifestURL, []string{"application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"})
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	var manifest trivyManifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&manifest); err != nil {
		return fmt.Errorf("decode Trivy OCI manifest: %w", err)
	}
	var digest string
	for _, layer := range manifest.Layers {
		if layer.MediaType == trivyLayerMediaType {
			digest = layer.Digest
			break
		}
	}
	if digest == "" {
		return errors.New("trivy OCI manifest has no database layer")
	}
	blobURL := base + "/v2/" + name + "/blobs/" + digest
	blob, err := m.registryRequest(ctx, blobURL, nil)
	if err != nil {
		return err
	}
	defer func() { _ = blob.Body.Close() }()
	gz, err := gzip.NewReader(io.LimitReader(blob.Body, 512<<20))
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		clean := filepath.Clean(h.Name)
		if clean != "trivy.db" && clean != "metadata.json" {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size < 1 || h.Size > 512<<20 {
			return errors.New("invalid Trivy database archive entry")
		}
		b, e := io.ReadAll(io.LimitReader(tr, h.Size+1))
		if e != nil || int64(len(b)) != h.Size {
			return errors.New("short Trivy database archive entry")
		}
		files[clean] = b
	}
	if len(files["trivy.db"]) == 0 || len(files["metadata.json"]) == 0 {
		return errors.New("trivy database archive is missing required files")
	}
	var metadata trivyMetadata
	if err := json.Unmarshal(files["metadata.json"], &metadata); err != nil {
		return errors.New("invalid Trivy metadata.json")
	}
	stage, err := os.MkdirTemp(filepath.Dir(dir), ".trivy-update-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(stage, name), data, 0600); err != nil {
			return err
		}
	}
	oldDir, err := os.MkdirTemp(filepath.Dir(dir), ".trivy-old-")
	if err != nil {
		return err
	}
	if err := os.Remove(oldDir); err != nil {
		return err
	}
	hadOldDir := true
	if err := os.Rename(dir, oldDir); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		hadOldDir = false
	}
	if err := os.Rename(stage, dir); err != nil {
		if hadOldDir {
			if restoreErr := os.Rename(oldDir, dir); restoreErr != nil {
				return errors.Join(err, fmt.Errorf("restore last-good Trivy database: %w", restoreErr))
			}
		}
		return err
	}
	if err := atomicWrite(filepath.Join(dir, ".last_updated"), []byte(m.now().UTC().Format(time.RFC3339)), 0600); err != nil {
		markerErr := fmt.Errorf("write Trivy freshness marker: %w", err)
		if removeErr := os.RemoveAll(dir); removeErr != nil {
			return errors.Join(markerErr, fmt.Errorf("remove incomplete Trivy database: %w", removeErr))
		}
		if hadOldDir {
			if restoreErr := os.Rename(oldDir, dir); restoreErr != nil {
				return errors.Join(markerErr, fmt.Errorf("restore last-good Trivy database: %w", restoreErr))
			}
		}
		return markerErr
	}
	if _, err := os.Stat(oldDir); err == nil {
		if err := os.RemoveAll(oldDir); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) registryRequest(ctx context.Context, target string, accept []string) (*http.Response, error) {
	request := func(token string) (*http.Response, error) {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if e != nil {
			return nil, e
		}
		if len(accept) > 0 {
			req.Header.Set("Accept", strings.Join(accept, ", "))
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return m.client.Do(req)
	}
	resp, err := request("")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return requireSuccess(resp)
	}
	challenge := resp.Header.Get("Www-Authenticate")
	_ = resp.Body.Close()
	if !strings.HasPrefix(strings.ToLower(challenge), "bearer ") {
		return nil, errors.New("OCI registry did not provide a Bearer challenge")
	}
	params := map[string]string{}
	for _, field := range strings.Split(strings.TrimSpace(challenge[7:]), ",") {
		pair := strings.SplitN(strings.TrimSpace(field), "=", 2)
		if len(pair) == 2 {
			params[strings.TrimSpace(pair[0])] = strings.Trim(pair[1], "\"")
		}
	}
	realm := params["realm"]
	if realm == "" {
		return nil, errors.New("OCI registry Bearer challenge has no realm")
	}
	tokenURL, err := url.Parse(realm)
	if err != nil {
		return nil, errors.New("invalid OCI registry token realm")
	}
	query := tokenURL.Query()
	query.Set("service", params["service"])
	query.Set("scope", params["scope"])
	tokenURL.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tokenURL.String(), nil)
	if err != nil {
		return nil, err
	}
	tokenResp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tokenResp.Body.Close() }()
	if tokenResp.StatusCode < 200 || tokenResp.StatusCode >= 300 {
		return nil, fmt.Errorf("OCI token service returned HTTP %d", tokenResp.StatusCode)
	}
	var token struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(tokenResp.Body, 1<<20)).Decode(&token); err != nil {
		return nil, err
	}
	value := token.Token
	if value == "" {
		value = token.AccessToken
	}
	if value == "" {
		return nil, errors.New("OCI token response has no token")
	}
	resp, err = request(value)
	if err != nil {
		return nil, err
	}
	return requireSuccess(resp)
}
func requireSuccess(resp *http.Response) (*http.Response, error) {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("OCI registry returned HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

func (m *Manager) HealthChecks() map[string]string {
	cvePath := filepath.Join(m.cfg.DataDir, "security", "cve", "nvd.json")
	_, _, cveErr := readCVEFile(cvePath)
	cveStatus := "error"
	if cveErr == nil {
		cveStatus = freshness(cvePath, filepath.Join(filepath.Dir(cvePath), ".last_updated"), m.now())
	}
	checks := map[string]string{"cve_nvd": cveStatus}
	if m.cfg.Trivy.Enabled {
		dir := filepath.Join(m.cfg.DataDir, "security", "trivy")
		db, dbErr := os.Stat(filepath.Join(dir, "trivy.db"))
		metadataBytes, metadataErr := os.ReadFile(filepath.Join(dir, "metadata.json"))
		var metadata trivyMetadata
		if dbErr != nil || db.Size() == 0 || metadataErr != nil || json.Unmarshal(metadataBytes, &metadata) != nil {
			checks["trivy_db"] = "error"
		} else {
			checks["trivy_db"] = freshness(filepath.Join(dir, "trivy.db"), filepath.Join(dir, ".last_updated"), m.now())
		}
	}
	return checks
}

func (m *Manager) HealthCheckOrder() []string {
	order := []string{"cve_nvd"}
	if m.cfg.Trivy.Enabled {
		order = append(order, "trivy_db")
	}
	return order
}
func freshness(dataPath, markerPath string, now time.Time) string {
	if _, err := os.Stat(dataPath); err != nil {
		return "error"
	}
	b, err := os.ReadFile(markerPath)
	if err != nil {
		return "degraded"
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	if err != nil {
		return "degraded"
	}
	if now.Sub(t) > maxAge {
		return "degraded"
	}
	return "ok"
}
func readCVEFile(path string) ([]json.RawMessage, map[string]json.RawMessage, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var records []json.RawMessage
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, nil, err
	}
	byID := make(map[string]json.RawMessage, len(records))
	for _, raw := range records {
		var rec cveRecord
		if err := json.Unmarshal(raw, &rec); err != nil || rec.ID == "" {
			return nil, nil, errors.New("invalid stored CVE record")
		}
		byID[rec.ID] = raw
	}
	return records, byID, nil
}
func mergedRecords(records map[string]json.RawMessage, ids []string) []json.RawMessage {
	out := make([]json.RawMessage, 0, len(ids))
	for _, id := range ids {
		out = append(out, records[id])
	}
	return out
}
func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".security-data-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer func() { _ = os.Remove(name) }()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return replaceFile(name, path)
}
