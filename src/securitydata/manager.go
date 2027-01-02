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
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/caslink/src/common/httpretry"
)

const (
	maxAge              = 72 * time.Hour
	trivyLayerMediaType = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"
)

type NVDConfig struct {
	Source string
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
	cfg             Config
	client          *http.Client
	now             func() time.Time
	mu              sync.RWMutex
	nvdRunFailure   string
	trivyRunFailure string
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

type cveRecord struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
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
		m.recordNVDRun(err)
		return err
	}
	m.recordNVDRun(nil)
	if m.cfg.Trivy.Enabled {
		if err := m.updateTrivy(ctx); err != nil {
			m.recordTrivyRun(err)
			return err
		}
		m.recordTrivyRun(nil)
	}
	return nil
}

func (m *Manager) updateNVD(ctx context.Context) error {
	return m.updateNVDFeeds(ctx)
}

func (m *Manager) warnNVDSkipped(count int, firstID string) {
	if count > 0 && m.cfg.Warnf != nil {
		m.cfg.Warnf("WARN cve_update: skipped %d NVD records with invalid timestamps; first CVE id %s", count, firstID)
	}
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
	var manifest trivyManifest
	err := m.registryDo(ctx, manifestURL, []string{"application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"}, func(resp *http.Response) error {
		body, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
		if err != nil {
			return err
		}
		if len(body) > 4<<20 {
			return errors.New("trivy OCI manifest exceeds size limit")
		}
		return json.Unmarshal(body, &manifest)
	})
	if err != nil {
		return fmt.Errorf("decode trivy OCI manifest: %w", err)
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
	files := map[string][]byte{}
	err = m.registryDo(ctx, blobURL, nil, func(blob *http.Response) error {
		files = map[string][]byte{}
		counted := &countingReader{reader: blob.Body}
		gz, err := gzip.NewReader(&io.LimitedReader{R: counted, N: (512 << 20) + 1})
		if err != nil {
			return err
		}
		defer func() { _ = gz.Close() }()
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				if counted.count > 512<<20 {
					return errors.New("trivy database archive exceeds size limit")
				}
				if blob.ContentLength >= 0 && counted.count < blob.ContentLength {
					return io.ErrUnexpectedEOF
				}
				return nil
			}
			if err != nil {
				return err
			}
			clean := filepath.Clean(h.Name)
			if clean != "trivy.db" && clean != "metadata.json" {
				continue
			}
			if h.Typeflag != tar.TypeReg || h.Size < 1 || h.Size > 512<<20 {
				return errors.New("invalid Trivy database archive entry")
			}
			data, err := io.ReadAll(io.LimitReader(tr, h.Size+1))
			if err != nil {
				return err
			}
			if int64(len(data)) != h.Size {
				return io.ErrUnexpectedEOF
			}
			files[clean] = data
		}
	})
	if err != nil {
		return err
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

type countingReader struct {
	reader io.Reader
	count  int64
}

func (r *countingReader) Read(buffer []byte) (int, error) {
	n, err := r.reader.Read(buffer)
	r.count += int64(n)
	return n, err
}

func (m *Manager) registryDo(ctx context.Context, target string, accept []string, consume func(*http.Response) error) error {
	var challenge string
	var unauthenticatedSuccess bool
	err := httpretry.DoWithResponse(ctx, m.client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		if len(accept) > 0 {
			req.Header.Set("Accept", strings.Join(accept, ", "))
		}
		return req, nil
	}, func(resp *http.Response) error {
		unauthenticatedSuccess = false
		challenge = ""
		if resp.StatusCode == http.StatusUnauthorized {
			challenge = resp.Header.Get("Www-Authenticate")
			return nil
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return httpretry.StatusError(resp)
		}
		unauthenticatedSuccess = true
		return consume(resp)
	})
	if err != nil || unauthenticatedSuccess {
		return err
	}
	if !strings.HasPrefix(strings.ToLower(challenge), "bearer ") {
		return errors.New("OCI registry did not provide a Bearer challenge")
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
		return errors.New("OCI registry Bearer challenge has no realm")
	}
	tokenURL, err := url.Parse(realm)
	if err != nil || tokenURL.Host == "" || tokenURL.User != nil || tokenURL.Fragment != "" || !registryTokenRealmAllowed(tokenURL) {
		return errors.New("invalid OCI registry token realm")
	}
	query := tokenURL.Query()
	query.Set("service", params["service"])
	query.Set("scope", params["scope"])
	tokenURL.RawQuery = query.Encode()
	var tokenBody []byte
	err = httpretry.DoWithResponse(ctx, m.client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(requestCtx, http.MethodGet, tokenURL.String(), nil)
	}, func(resp *http.Response) error {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return httpretry.StatusError(resp)
		}
		var readErr error
		tokenBody, readErr = io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
		if readErr == nil && len(tokenBody) > 1<<20 {
			return errors.New("OCI token response exceeds size limit")
		}
		return readErr
	})
	if err != nil {
		return err
	}
	var token struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(tokenBody, &token); err != nil {
		return err
	}
	value := token.Token
	if value == "" {
		value = token.AccessToken
	}
	if value == "" {
		return errors.New("OCI token response has no token")
	}
	return httpretry.DoWithResponse(ctx, m.client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		if len(accept) > 0 {
			req.Header.Set("Accept", strings.Join(accept, ", "))
		}
		req.Header.Set("Authorization", "Bearer "+value)
		return req, nil
	}, func(resp *http.Response) error {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return httpretry.StatusError(resp)
		}
		return consume(resp)
	})
}

func registryTokenRealmAllowed(u *url.URL) bool {
	if u == nil || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (m *Manager) HealthChecks() map[string]string {
	cvePath := filepath.Join(m.cfg.DataDir, "security", "cve", "nvd.json")
	_, _, cveErr := readCVEFile(cvePath)
	cveStatus := "error"
	if cveErr == nil {
		cveStatus = freshness(cvePath, filepath.Join(filepath.Dir(cvePath), ".last_updated"), m.now())
		m.mu.RLock()
		if m.nvdRunFailure != "" {
			cveStatus = m.nvdRunFailure
		}
		m.mu.RUnlock()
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
			m.mu.RLock()
			if m.trivyRunFailure != "" {
				checks["trivy_db"] = m.trivyRunFailure
			}
			m.mu.RUnlock()
		}
	}
	return checks
}

func (m *Manager) recordNVDRun(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nvdRunFailure = sourceFailureHealth(err, m.cfg.NVD.Source)
}

func (m *Manager) recordTrivyRun(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.trivyRunFailure = sourceFailureHealth(err, m.cfg.Trivy.Source)
}

func sourceFailureHealth(err error, source string) string {
	if err == nil {
		return ""
	}
	if strings.TrimSpace(source) == "" {
		return "error"
	}
	var status *httpretry.HTTPStatusError
	if errors.As(err, &status) {
		switch status.Status {
		case http.StatusNotFound, http.StatusGone, http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed:
			return "error"
		default:
			return "degraded"
		}
	}
	if Retryable(err) {
		return "degraded"
	}
	return "degraded"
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
