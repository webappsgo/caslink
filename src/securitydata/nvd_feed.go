package securitydata

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/httpretry"
)

const (
	nvdFeedMaxMetaBytes = 1 << 20
	nvdFeedMaxGzipBytes = 512 << 20
)

type nvdFeedMetadata struct {
	LastModifiedDate string
	Size             int64
	GzipSize         int64
	SHA256           string
	raw              []byte
}

type nvdFeedDocument struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE json.RawMessage `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdFeedContents struct {
	records      map[string]json.RawMessage
	skipped      int
	firstSkipped string
}

func (m *Manager) updateNVDFeeds(ctx context.Context) error {
	if strings.TrimSpace(m.cfg.NVD.Source) == "" {
		return errors.New("NVD feed source is empty")
	}
	base := strings.TrimRight(strings.TrimSpace(m.cfg.NVD.Source), "/")
	dir := filepath.Join(m.cfg.DataDir, "security", "cve")
	feedsDir := filepath.Join(dir, "feeds")
	if err := os.MkdirAll(feedsDir, 0700); err != nil {
		return fmt.Errorf("create NVD feed cache: %w", err)
	}
	dataPath := filepath.Join(dir, "nvd.json")
	oldData, err := os.ReadFile(dataPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read last-good NVD file: %w", err)
	}
	_, oldRecords, parseErr := readCVEFile(dataPath)
	fullRefresh := parseErr != nil
	markerPath := filepath.Join(dir, ".last_updated")
	marker, markerErr := os.ReadFile(markerPath)
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return fmt.Errorf("read NVD freshness marker: %w", markerErr)
	}
	lastUpdated, parseMarkerErr := time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
	if parseMarkerErr != nil || m.now().Sub(lastUpdated) > 7*24*time.Hour {
		fullRefresh = true
	}
	if !hasCompleteNVDFeedCache(feedsDir, m.now().UTC().Year()) {
		fullRefresh = true
	}
	merged := make(map[string]json.RawMessage, len(oldRecords))
	if !fullRefresh {
		for id, record := range oldRecords {
			merged[id] = record
		}
	}
	feedNames := make([]string, 0, m.now().UTC().Year()-2000)
	if fullRefresh {
		for year := 2002; year <= m.now().UTC().Year(); year++ {
			feedNames = append(feedNames, strconv.Itoa(year))
		}
	}
	feedNames = append(feedNames, "modified")
	skipped, firstSkipped, changed := 0, "", false
	for _, name := range feedNames {
		metadata, err := m.fetchNVDFeedMetadata(ctx, base, name)
		if err != nil {
			m.warnNVDSkipped(skipped, firstSkipped)
			return classifyNVDFeedFailure(name+" metadata", err)
		}
		stem := "nvdcve-2.0-" + name
		feedPath := filepath.Join(feedsDir, stem+".json.gz")
		metadataPath := filepath.Join(feedsDir, stem+".meta")
		cachedMetadata, cachedMetadataErr := readNVDFeedMetadata(metadataPath)
		feedExists := false
		if info, statErr := os.Stat(feedPath); statErr == nil && info.Mode().IsRegular() {
			feedExists = true
		} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("inspect cached NVD feed %s: %w", name, statErr)
		}
		cacheMatches := cachedMetadataErr == nil && cachedMetadata.SHA256 == metadata.SHA256 && feedExists
		needsRecords := fullRefresh || name == "modified" && !cacheMatches
		var contents nvdFeedContents
		if cacheMatches && needsRecords {
			contents, err = readNVDFeed(feedPath, metadata)
			if err != nil {
				cacheMatches = false
			}
		}
		if !cacheMatches {
			contents, err = m.downloadNVDFeed(ctx, base, name, metadata, feedPath)
			if err != nil {
				skipped += contents.skipped
				if firstSkipped == "" {
					firstSkipped = contents.firstSkipped
				}
				m.warnNVDSkipped(skipped, firstSkipped)
				return classifyNVDFeedFailure(name+" feed", err)
			}
			if err := writeNVDFeedAtomic(metadataPath, metadata.raw); err != nil {
				return fmt.Errorf("cache NVD feed metadata %s: %w", name, err)
			}
			changed = true
		}
		if needsRecords {
			mergeNVDFeedRecords(merged, contents)
			skipped += contents.skipped
			if firstSkipped == "" {
				firstSkipped = contents.firstSkipped
			}
		}
	}
	if skipped > 0 {
		m.warnNVDSkipped(skipped, firstSkipped)
	}
	if changed || fullRefresh {
		ids := make([]string, 0, len(merged))
		for id := range merged {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		encoded, err := json.Marshal(mergedRecords(merged, ids))
		if err != nil {
			return fmt.Errorf("encode merged NVD records: %w", err)
		}
		if !json.Valid(encoded) {
			return errors.New("merged NVD dataset is invalid")
		}
		if err := writeNVDFeedAtomic(dataPath, encoded); err != nil {
			return fmt.Errorf("replace NVD dataset: %w", err)
		}
	}
	if err := writeNVDFeedAtomic(markerPath, []byte(m.now().UTC().Format(time.RFC3339))); err != nil {
		markerErr := fmt.Errorf("write NVD freshness marker: %w", err)
		if changed || fullRefresh {
			if len(oldData) > 0 {
				if restoreErr := writeNVDFeedAtomic(dataPath, oldData); restoreErr != nil {
					return errors.Join(markerErr, fmt.Errorf("restore last-good NVD data: %w", restoreErr))
				}
			} else if removeErr := os.Remove(dataPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				return errors.Join(markerErr, fmt.Errorf("remove incomplete first NVD dataset: %w", removeErr))
			}
		}
		return markerErr
	}
	return nil
}

func hasCompleteNVDFeedCache(feedsDir string, currentYear int) bool {
	for year := 2002; year <= currentYear; year++ {
		if !hasCachedNVDFeed(feedsDir, strconv.Itoa(year)) {
			return false
		}
	}
	return hasCachedNVDFeed(feedsDir, "modified")
}

func hasCachedNVDFeed(feedsDir, name string) bool {
	stem := "nvdcve-2.0-" + name
	if _, err := readNVDFeedMetadata(filepath.Join(feedsDir, stem+".meta")); err != nil {
		return false
	}
	info, err := os.Stat(filepath.Join(feedsDir, stem+".json.gz"))
	return err == nil && info.Mode().IsRegular()
}

func (m *Manager) fetchNVDFeedMetadata(ctx context.Context, base, name string) (nvdFeedMetadata, error) {
	feedURL := base + "/nvdcve-2.0-" + name + ".meta"
	requestCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	var body []byte
	var metadata nvdFeedMetadata
	err := httpretry.DoWithResponsePolicy(requestCtx, m.client, 3, time.Second, func(attemptCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(attemptCtx, http.MethodGet, feedURL, nil)
	}, func(resp *http.Response) error {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return httpretry.StatusError(resp)
		}
		var readErr error
		body, readErr = io.ReadAll(io.LimitReader(resp.Body, nvdFeedMaxMetaBytes+1))
		if readErr != nil {
			return retryable(readErr)
		}
		if len(body) > nvdFeedMaxMetaBytes {
			return errors.New("NVD feed metadata exceeds its size limit")
		}
		var parseErr error
		metadata, parseErr = parseNVDFeedMetadata(body)
		if parseErr != nil {
			return retryable(parseErr)
		}
		metadata.raw = append(metadata.raw[:0], body...)
		return nil
	}, retryNVDRequest, 5*time.Minute)
	if err != nil {
		return nvdFeedMetadata{}, err
	}
	return metadata, nil
}

func (m *Manager) downloadNVDFeed(ctx context.Context, base, name string, metadata nvdFeedMetadata, feedPath string) (nvdFeedContents, error) {
	feedURL := base + "/nvdcve-2.0-" + name + ".json.gz"
	requestCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	stage, err := os.CreateTemp(filepath.Dir(feedPath), "."+filepath.Base(feedPath)+"-*.tmp")
	if err != nil {
		return nvdFeedContents{}, err
	}
	stagePath := stage.Name()
	defer func() { _ = os.Remove(stagePath) }()
	if err := stage.Chmod(0600); err != nil {
		_ = stage.Close()
		return nvdFeedContents{}, err
	}
	var contents nvdFeedContents
	err = httpretry.DoWithResponsePolicy(requestCtx, m.client, 3, time.Second, func(attemptCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(attemptCtx, http.MethodGet, feedURL, nil)
	}, func(resp *http.Response) error {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return httpretry.StatusError(resp)
		}
		if resp.ContentLength > nvdFeedMaxGzipBytes {
			return errors.New("NVD feed exceeds compressed size limit")
		}
		if _, err := stage.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if err := stage.Truncate(0); err != nil {
			return err
		}
		written, copyErr := io.Copy(stage, io.LimitReader(resp.Body, nvdFeedMaxGzipBytes+1))
		if copyErr != nil {
			return retryable(copyErr)
		}
		if written != metadata.GzipSize || resp.ContentLength >= 0 && written != resp.ContentLength {
			return retryable(errors.New("short or unexpected NVD feed body"))
		}
		if err := stage.Sync(); err != nil {
			return err
		}
		if _, err := stage.Seek(0, io.SeekStart); err != nil {
			return err
		}
		contents, err = parseNVDFeedReader(stage, metadata)
		if err != nil {
			return err
		}
		return nil
	}, retryNVDRequest, 5*time.Minute)
	if err != nil {
		_ = stage.Close()
		return contents, err
	}
	closeErr := stage.Close()
	if closeErr != nil {
		return contents, closeErr
	}
	if err := os.Rename(stagePath, feedPath); err != nil {
		return nvdFeedContents{}, err
	}
	return contents, nil
}

func retryNVDRequest(method string, headers http.Header, err error) bool {
	var status *httpretry.HTTPStatusError
	if errors.As(err, &status) {
		switch status.Status {
		case http.StatusNotFound, http.StatusGone, http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed:
			return false
		default:
			return true
		}
	}
	return Retryable(err) || httpretry.CanRetry(method, headers, err)
}

func classifyNVDFeedFailure(source string, err error) error {
	var status *httpretry.HTTPStatusError
	if errors.As(err, &status) {
		switch status.Status {
		case http.StatusNotFound, http.StatusGone, http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed:
			return fmt.Errorf("NVD %s source rejected the request: HTTP %d: %w", source, status.Status, err)
		}
	}
	return retryable(fmt.Errorf("NVD %s update failed: %w", source, err))
}

func parseNVDFeedMetadata(raw []byte) (nvdFeedMetadata, error) {
	values := make(map[string]string, 5)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, found := strings.Cut(line, ":")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !found || key == "" || value == "" {
			return nvdFeedMetadata{}, errors.New("invalid NVD feed metadata line")
		}
		if _, exists := values[key]; exists {
			return nvdFeedMetadata{}, fmt.Errorf("duplicate NVD feed metadata field %q", key)
		}
		values[key] = value
	}
	size, sizeErr := strconv.ParseInt(values["size"], 10, 64)
	gzipSize, gzipErr := strconv.ParseInt(values["gzSize"], 10, 64)
	if gzipSize == 0 {
		gzipSize, gzipErr = strconv.ParseInt(values["zipSize"], 10, 64)
	}
	digest, digestErr := hex.DecodeString(values["sha256"])
	if values["lastModifiedDate"] == "" || sizeErr != nil || gzipErr != nil || size < 0 || size == math.MaxInt64 || gzipSize <= 0 || digestErr != nil || len(digest) != sha256.Size {
		return nvdFeedMetadata{}, errors.New("NVD feed metadata is incomplete or invalid")
	}
	return nvdFeedMetadata{LastModifiedDate: values["lastModifiedDate"], Size: size, GzipSize: gzipSize, SHA256: strings.ToLower(values["sha256"])}, nil
}

func readNVDFeedMetadata(path string) (nvdFeedMetadata, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nvdFeedMetadata{}, err
	}
	return parseNVDFeedMetadata(body)
}

func parseNVDFeedReader(compressed io.Reader, metadata nvdFeedMetadata) (nvdFeedContents, error) {
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return nvdFeedContents{}, retryable(fmt.Errorf("open NVD gzip feed: %w", err))
	}
	defer func() { _ = gz.Close() }()
	hasher := sha256.New()
	counted := &nvdHashReader{reader: io.LimitReader(gz, metadata.Size+1), hash: hasher}
	decoder := json.NewDecoder(counted)
	var document nvdFeedDocument
	if err := decoder.Decode(&document); err != nil {
		return nvdFeedContents{}, retryable(fmt.Errorf("parse NVD feed JSON: %w", err))
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("multiple JSON documents in NVD feed")
		}
		return nvdFeedContents{}, retryable(fmt.Errorf("validate NVD feed JSON end: %w", err))
	}
	if counted.count != metadata.Size || hex.EncodeToString(hasher.Sum(nil)) != metadata.SHA256 {
		return nvdFeedContents{}, retryable(errors.New("NVD feed size or SHA-256 checksum mismatch"))
	}
	if document.TotalResults < 0 || document.TotalResults > 0 && len(document.Vulnerabilities) == 0 || document.Vulnerabilities == nil && document.TotalResults != 0 {
		return nvdFeedContents{}, retryable(errors.New("NVD feed is missing vulnerabilities"))
	}
	contents := nvdFeedContents{records: make(map[string]json.RawMessage)}
	for _, entry := range document.Vulnerabilities {
		var record cveRecord
		if err := json.Unmarshal(entry.CVE, &record); err != nil {
			contents.skipped++
			if contents.firstSkipped == "" {
				contents.firstSkipped = "unknown"
			}
			continue
		}
		id := strings.TrimSpace(record.ID)
		if id == "" || !validNVDTimestamp(record.Published) || !validNVDTimestamp(record.LastModified) {
			contents.skipped++
			if contents.firstSkipped == "" {
				contents.firstSkipped = id
				if contents.firstSkipped == "" {
					contents.firstSkipped = "unknown"
				}
			}
			continue
		}
		contents.records[id] = append(json.RawMessage(nil), entry.CVE...)
	}
	if len(document.Vulnerabilities) > 0 && len(contents.records) == 0 {
		return contents, retryable(errors.New("non-empty NVD feed contains no valid CVE records"))
	}
	return contents, nil
}

func readNVDFeed(path string, metadata nvdFeedMetadata) (nvdFeedContents, error) {
	file, err := os.Open(path)
	if err != nil {
		return nvdFeedContents{}, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nvdFeedContents{}, err
	}
	if info.Size() != metadata.GzipSize {
		_ = file.Close()
		return nvdFeedContents{}, retryable(errors.New("cached NVD feed size mismatch"))
	}
	contents, parseErr := parseNVDFeedReader(file, metadata)
	closeErr := file.Close()
	if parseErr != nil || closeErr != nil {
		return contents, errors.Join(parseErr, closeErr)
	}
	return contents, nil
}

func mergeNVDFeedRecords(target map[string]json.RawMessage, contents nvdFeedContents) {
	for id, record := range contents.records {
		target[id] = record
	}
}

type nvdHashReader struct {
	reader io.Reader
	hash   hash.Hash
	count  int64
}

func (r *nvdHashReader) Read(buffer []byte) (int, error) {
	n, err := r.reader.Read(buffer)
	if n > 0 {
		_, _ = r.hash.Write(buffer[:n])
		r.count += int64(n)
	}
	return n, err
}

func writeNVDFeedAtomic(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}
